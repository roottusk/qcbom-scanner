// Package algorithm maps detector facts onto published algorithm family
// and name forms.
//
// Detection records what showed up in source or a lockfile. This package
// only identifies the standard name, family, and parameter set when the
// evidence already includes them. It does not assign a migration-planning
// verdict, and it does not use certificate OIDs or binary key lengths.
package algorithm

import (
	"regexp"
	"strings"
	"unicode"
)

// Family is the inventory grouping from published standards (hash, MAC,
// KEM, …). It describes what the algorithm does.
type Family string

const (
	FamilyHash             Family = "hash"
	FamilyMAC              Family = "mac"
	FamilyKDF              Family = "kdf"
	FamilyPasswordHash     Family = "password-hash"
	FamilyAES              Family = "aes"
	FamilyAEAD             Family = "aead"
	FamilyCurve            Family = "curve"
	FamilyRSA              Family = "rsa"
	FamilySignature        Family = "signature"
	FamilyKeyEstablishment Family = "key-establishment"
	FamilyKEM              Family = "kem"
	FamilyHybridKEM        Family = "hybrid-kem"
	FamilyProtocol         Family = "protocol"
	FamilyLibrary          Family = "library"
	FamilyUnknown          Family = "unknown"
)

// Role is the policy-facing bucket a later ruleset can label.
// Identification fills this; nist_pqc turns it into a verdict.
type Role string

const (
	RoleClassicalPublicKey Role = "classical-public-key"
	RoleNISTPQC            Role = "nist-pqc"
	RoleHybridTransition   Role = "hybrid-transition"
	RoleInformational      Role = "informational"
	RoleUnknown            Role = "unknown"
)

// Identity is the standard reading of a detector fact.
type Identity struct {
	Name          string
	Family        Family
	ParameterSet  string
	Role          Role
	EarlierName   string
	ClassicalPart string
	PQCPart       string
	JOSE          bool
}

type spec struct {
	keys         []string
	name         string
	family       Family
	role         Role
	defaultParam string
	jose         bool
	earlier      string
}

// Identify reads cryptoName / paramSet / primitive and returns a standard
// identity. Unknown evidence stays unknown so a later ruleset can leave it
// unclassified.
func Identify(cryptoName, paramSet, primitive string) Identity {
	blob := strings.TrimSpace(cryptoName + " " + paramSet)
	compactBlob := compact(blob)
	compactName := compact(cryptoName)
	compactParam := compact(paramSet)

	if id, ok := matchHybrid(compactName, compactParam, compactBlob, paramSet); ok {
		return id
	}
	if id, ok := matchPQC(cryptoName, paramSet, compactName, compactParam, compactBlob); ok {
		return id
	}
	if id, ok := lookupExact(compactName); ok {
		return withEvidenceParam(id, cryptoName, paramSet)
	}
	if id, ok := lookupFamilyPrefix(compactName); ok {
		return withEvidenceParam(id, cryptoName, paramSet)
	}
	if id, ok := lookupExact(compactParam); ok && compactName == "" {
		return withEvidenceParam(id, cryptoName, paramSet)
	}
	if id, ok := matchKnownSubstring(compactName, compactParam, compactBlob); ok {
		return withEvidenceParam(id, cryptoName, paramSet)
	}
	if id, ok := lookupExact(compactParam); ok {
		return withEvidenceParam(id, cryptoName, paramSet)
	}

	id := Identity{
		Name:         firstNonEmpty(cryptoName, paramSet, "unknown"),
		Family:       FamilyUnknown,
		ParameterSet: strings.TrimSpace(paramSet),
		Role:         RoleUnknown,
	}
	switch strings.ToLower(strings.TrimSpace(primitive)) {
	case "hash", "symmetric", "kdf", "library":
		id.Role = RoleInformational
		if primitive == "library" {
			id.Family = FamilyLibrary
		}
	case "protocol":
		id.Family = FamilyProtocol
		id.Role = RoleInformational
	}
	return id
}

func matchHybrid(compactName, compactParam, compactBlob, paramSet string) (Identity, bool) {
	for _, h := range hybrids {
		for _, key := range h.keys {
			ck := compact(key)
			if compactName == ck || compactParam == ck || strings.Contains(compactBlob, ck) {
				id := Identity{
					Name:          h.name,
					Family:        FamilyHybridKEM,
					ParameterSet:  firstNonEmpty(strings.TrimSpace(paramSet), h.name),
					Role:          RoleHybridTransition,
					ClassicalPart: h.classical,
					PQCPart:       h.pqc,
					EarlierName:   h.earlier,
				}
				if !strings.EqualFold(id.ParameterSet, h.name) && compact(id.ParameterSet) != ck {
					id.ParameterSet = h.name
				}
				return id, true
			}
		}
	}
	return Identity{}, false
}

func matchPQC(cryptoName, paramSet, compactName, compactParam, compactBlob string) (Identity, bool) {
	src := cryptoName + " " + paramSet
	if m := slhRe.FindStringSubmatch(src); m != nil {
		hash := strings.ToUpper(m[1])
		set := "SLH-DSA-" + hash + "-" + m[2] + strings.ToLower(m[3])
		return Identity{
			Name:         "SLH-DSA",
			Family:       FamilySignature,
			ParameterSet: set,
			Role:         RoleNISTPQC,
		}, true
	}
	if m := hashSLHRe.FindStringSubmatch(src); m != nil {
		hash := strings.ToUpper(m[1])
		set := "HashSLH-DSA-" + hash + "-" + m[2] + strings.ToLower(m[3])
		return Identity{
			Name:         "HashSLH-DSA",
			Family:       FamilySignature,
			ParameterSet: set,
			Role:         RoleNISTPQC,
		}, true
	}
	if strings.Contains(compactBlob, "SLHDSA") || strings.Contains(compactBlob, "SPHINCS") {
		param := extractSLHParam(src)
		id := Identity{
			Name:         "SLH-DSA",
			Family:       FamilySignature,
			ParameterSet: firstNonEmpty(param, keepIfSpecific(paramSet, "SLH-DSA", "SPHINCS", "SPHINCS+")),
			Role:         RoleNISTPQC,
		}
		if strings.Contains(compactBlob, "SPHINCS") {
			id.EarlierName = "SPHINCS+"
			id.Name = firstNonEmpty(strings.TrimSpace(cryptoName), "SPHINCS+")
		}
		return id, true
	}

	if m := mlkemRe.FindStringSubmatch(src); m != nil {
		return Identity{
			Name:         "ML-KEM",
			Family:       FamilyKEM,
			ParameterSet: "ML-KEM-" + m[1],
			Role:         RoleNISTPQC,
		}, true
	}
	if m := kyberRe.FindStringSubmatch(src); m != nil {
		return Identity{
			Name:         "ML-KEM",
			Family:       FamilyKEM,
			ParameterSet: "Kyber" + m[1],
			Role:         RoleNISTPQC,
			EarlierName:  "Kyber",
		}, true
	}
	if strings.Contains(compactBlob, "MLKEM") || compactName == "KYBER" || compactParam == "KYBER" || strings.Contains(compactBlob, "KYBER") {
		id := Identity{
			Name:         "ML-KEM",
			Family:       FamilyKEM,
			ParameterSet: keepIfSpecific(paramSet, "ML-KEM", "MLKEM", "KYBER"),
			Role:         RoleNISTPQC,
		}
		if strings.Contains(compactBlob, "KYBER") {
			id.EarlierName = "Kyber"
		}
		if id.ParameterSet == "" && compactName != "MLKEM" && compactName != "KYBER" && looksLikeParam(cryptoName) {
			id.ParameterSet = strings.TrimSpace(cryptoName)
		}
		return id, true
	}

	if m := mldsaRe.FindStringSubmatch(src); m != nil {
		return Identity{
			Name:         "ML-DSA",
			Family:       FamilySignature,
			ParameterSet: "ML-DSA-" + m[1],
			Role:         RoleNISTPQC,
		}, true
	}
	if m := dilithiumRe.FindStringSubmatch(src); m != nil {
		return Identity{
			Name:         "ML-DSA",
			Family:       FamilySignature,
			ParameterSet: "Dilithium" + m[1],
			Role:         RoleNISTPQC,
			EarlierName:  "Dilithium",
		}, true
	}
	if strings.Contains(compactBlob, "MLDSA") || strings.Contains(compactBlob, "DILITHIUM") {
		id := Identity{
			Name:         "ML-DSA",
			Family:       FamilySignature,
			ParameterSet: keepIfSpecific(paramSet, "ML-DSA", "MLDSA", "DILITHIUM"),
			Role:         RoleNISTPQC,
		}
		if strings.Contains(compactBlob, "DILITHIUM") {
			id.EarlierName = "Dilithium"
		}
		return id, true
	}

	if strings.Contains(compactBlob, "FNDSA") || strings.Contains(compactBlob, "FALCON") {
		return Identity{
			Name:         firstNonEmpty(strings.TrimSpace(cryptoName), "FN-DSA"),
			Family:       FamilySignature,
			ParameterSet: strings.TrimSpace(paramSet),
			Role:         RoleNISTPQC,
			EarlierName:  falconEarlier(compactBlob),
		}, true
	}
	return Identity{}, false
}

func lookupExact(compactKey string) (Identity, bool) {
	if compactKey == "" {
		return Identity{}, false
	}
	sp, ok := byCompact[compactKey]
	if !ok {
		return Identity{}, false
	}
	return identityFromSpec(sp), true
}

func matchKnownSubstring(compactName, compactParam, compactBlob string) (Identity, bool) {
	bestLen := 0
	var best spec
	found := false
	for _, sp := range catalog {
		for _, key := range sp.keys {
			ck := compact(key)
			if len(ck) < 4 {
				continue
			}
			if strings.Contains(compactName, ck) || strings.Contains(compactParam, ck) || strings.Contains(compactBlob, ck) {
				if len(ck) > bestLen {
					bestLen = len(ck)
					best = sp
					found = true
				}
			}
		}
	}
	// Short names such as RSA, DSA, AES, DH need token or equality checks so
	// ML-DSA is never read as DSA.
	if !found {
		for _, tok := range tokens(compactName + " " + compactParam) {
			if sp, ok := byCompact[tok]; ok {
				return identityFromSpec(sp), true
			}
		}
		for _, short := range shortNames {
			if compactName == short || compactParam == short {
				if sp, ok := byCompact[short]; ok {
					return identityFromSpec(sp), true
				}
			}
		}
	}
	if !found {
		return Identity{}, false
	}
	return identityFromSpec(best), true
}

func identityFromSpec(sp spec) Identity {
	return Identity{
		Name:         sp.name,
		Family:       sp.family,
		ParameterSet: sp.defaultParam,
		Role:         sp.role,
		EarlierName:  sp.earlier,
		JOSE:         sp.jose,
	}
}

func lookupFamilyPrefix(compactName string) (Identity, bool) {
	switch {
	case strings.HasPrefix(compactName, "RSA") && compactName != "RSA":
		if id, ok := lookupExact("RSA"); ok {
			return id, true
		}
	case strings.HasPrefix(compactName, "AES") && compactName != "AES":
		if id, ok := lookupExact("AES"); ok {
			return id, true
		}
	case strings.HasPrefix(compactName, "SHA3"):
		return Identity{Name: "SHA-3", Family: FamilyHash, Role: RoleInformational}, true
	case strings.HasPrefix(compactName, "SHAKE"):
		return Identity{Name: "SHAKE", Family: FamilyHash, Role: RoleInformational}, true
	}
	return Identity{}, false
}

func withEvidenceParam(id Identity, cryptoName, paramSet string) Identity {
	if extracted := extractParameterSet(cryptoName, paramSet); extracted != "" {
		id.ParameterSet = extracted
		return id
	}
	if id.ParameterSet == "" {
		if fromName := canonicalParam(cryptoName); fromName != "" && compact(fromName) != compact(id.Name) {
			if compact(cryptoName) != compact(id.Name) {
				id.ParameterSet = fromName
			}
		}
	}
	p := strings.TrimSpace(paramSet)
	if p == "" {
		return id
	}
	canon := canonicalParam(p)
	if canon == "" {
		canon = p
	}
	if id.ParameterSet == "" || isGenericParam(id.ParameterSet) {
		if !isGenericParam(canon) || id.ParameterSet == "" {
			id.ParameterSet = canon
		}
		return id
	}
	if !isGenericParam(canon) {
		id.ParameterSet = canon
	}
	return id
}

func extractParameterSet(cryptoName, paramSet string) string {
	src := cryptoName + " " + paramSet
	if m := slhRe.FindStringSubmatch(src); m != nil {
		return "SLH-DSA-" + strings.ToUpper(m[1]) + "-" + m[2] + strings.ToLower(m[3])
	}
	if m := mlkemRe.FindStringSubmatch(src); m != nil {
		return "ML-KEM-" + m[1]
	}
	if m := mldsaRe.FindStringSubmatch(src); m != nil {
		return "ML-DSA-" + m[1]
	}
	if m := kyberRe.FindStringSubmatch(src); m != nil {
		return "Kyber" + m[1]
	}
	if m := dilithiumRe.FindStringSubmatch(src); m != nil {
		return "Dilithium" + m[1]
	}
	if m := rsaBitsRe.FindStringSubmatch(src); m != nil {
		return "RSA-" + m[1]
	}
	if m := curveRe.FindStringSubmatch(src); m != nil {
		return canonicalCurve(m[0])
	}
	if m := aesModeRe.FindStringSubmatch(src); m != nil {
		bits := m[1]
		mode := strings.ToUpper(m[2])
		if bits != "" {
			return "AES-" + bits + "-" + mode
		}
		return "AES-" + mode
	}
	return ""
}

func canonicalParam(p string) string {
	if c := canonicalCurve(p); c != "" {
		return c
	}
	switch compact(p) {
	case "SHA256":
		return "SHA-256"
	case "SHA384":
		return "SHA-384"
	case "SHA512":
		return "SHA-512"
	case "SHA224":
		return "SHA-224"
	case "SHA1":
		return "SHA-1"
	case "AESGCM", "AES/GCM":
		return "AES-GCM"
	case "AESCBC":
		return "AES-CBC"
	case "AESCTR":
		return "AES-CTR"
	}
	return strings.TrimSpace(p)
}

func canonicalCurve(s string) string {
	switch compact(s) {
	case "P256", "SECP256R1", "SECP256", "PRIME256V1":
		return "P-256"
	case "P384", "SECP384R1", "SECP384":
		return "P-384"
	case "P521", "SECP521R1", "SECP521":
		return "P-521"
	case "ED25519":
		return "Ed25519"
	case "ED448":
		return "Ed448"
	case "X25519":
		return "X25519"
	case "X448":
		return "X448"
	}
	return ""
}

func extractSLHParam(src string) string {
	if m := slhRe.FindStringSubmatch(src); m != nil {
		return "SLH-DSA-" + strings.ToUpper(m[1]) + "-" + m[2] + strings.ToLower(m[3])
	}
	return ""
}

func keepIfSpecific(paramSet string, generics ...string) string {
	p := strings.TrimSpace(paramSet)
	if p == "" {
		return ""
	}
	cp := compact(p)
	for _, g := range generics {
		if cp == compact(g) {
			return ""
		}
	}
	return p
}

func isGenericParam(p string) bool {
	switch compact(p) {
	case "", "RSA", "ECDSA", "ECDH", "EC", "DSA", "AES", "TLS", "JWT", "MLKEM", "MLDSA", "SLHDSA":
		return true
	}
	return false
}

func looksLikeParam(name string) bool {
	return extractParameterSet(name, "") != ""
}

func falconEarlier(compactBlob string) string {
	if strings.Contains(compactBlob, "FALCON") {
		return "Falcon"
	}
	return ""
}

func compact(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func tokens(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if c := compact(f); c != "" {
			out = append(out, c)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

var (
	mlkemRe     = regexp.MustCompile(`(?i)(?:ML-?KEM)[-_ ]?(512|768|1024)`)
	kyberRe     = regexp.MustCompile(`(?i)KYBER[-_ ]?(512|768|1024)`)
	mldsaRe     = regexp.MustCompile(`(?i)(?:ML-?DSA)[-_ ]?(44|65|87)`)
	dilithiumRe = regexp.MustCompile(`(?i)DILITHIUM[-_ ]?([235])`)
	slhRe       = regexp.MustCompile(`(?i)(?:SLH-?DSA)[-_ ]?(SHA2|SHAKE)[-_ ]?(128|192|256)[-_ ]?([sf])`)
	hashSLHRe   = regexp.MustCompile(`(?i)(?:HASHSLH-?DSA|HASH-SLH-DSA)[-_ ]?(SHA2|SHAKE)[-_ ]?(128|192|256)[-_ ]?([sf])`)
	rsaBitsRe   = regexp.MustCompile(`(?i)RSA[-_ ]?(1024|2048|3072|4096)`)
	curveRe     = regexp.MustCompile(`(?i)(P-?256|P-?384|P-?521|SECP256R1|SECP384R1|SECP521R1|PRIME256V1|ED25519|ED448|X25519|X448)`)
	aesModeRe   = regexp.MustCompile(`(?i)AES[-_ ]?(128|192|256)?[-_ /]?(GCM|CCM|CBC|CTR|ECB|OFB|CFB|XTS|KW|SIV)`)
)
