package callsite

import (
	"regexp"
	"strings"
	"unicode"
)

// Reading is the inventory name taken from a literal the source stated.
type Reading struct {
	Name      string
	ParamSet  string
	Primitive string
	OK        bool
}

// ReadAlgorithm maps a library literal onto an inventory name.
// The table is QCBOM's own; it covers names the fixtures and the five
// language libraries already use. An unrecognized non-empty literal is
// returned as-is so the row stays visible for review.
func ReadAlgorithm(literal string) Reading {
	raw := strings.TrimSpace(literal)
	if raw == "" {
		return Reading{}
	}
	key := compact(raw)

	if r, ok := readTransformation(raw); ok {
		return r
	}
	if r, ok := namedAlgorithms[key]; ok {
		return r
	}
	if m := mlkem.FindStringSubmatch(raw); m != nil {
		return Reading{Name: "ML-KEM", ParamSet: "ML-KEM-" + m[1], Primitive: "kem", OK: true}
	}
	if m := mldsa.FindStringSubmatch(raw); m != nil {
		return Reading{Name: "ML-DSA", ParamSet: "ML-DSA-" + m[1], Primitive: "signature", OK: true}
	}
	if strings.Contains(key, "SLHDSA") {
		return Reading{Name: "SLH-DSA", ParamSet: raw, Primitive: "signature", OK: true}
	}
	if m := withRSA.FindStringSubmatch(raw); m != nil {
		return Reading{Name: "RSA", ParamSet: strings.ToUpper(m[1]) + "withRSA", Primitive: "signature", OK: true}
	}
	if m := withECDSA.FindStringSubmatch(raw); m != nil {
		return Reading{Name: "ECDSA", ParamSet: strings.ToUpper(m[1]) + "withECDSA", Primitive: "signature", OK: true}
	}
	if strings.HasPrefix(key, "HMACSHA") || strings.HasPrefix(key, "HMAC") {
		return Reading{Name: "HMAC", ParamSet: raw, Primitive: "mac", OK: true}
	}
	if strings.Contains(key, "RSA") && !strings.Contains(key, "MLDSA") {
		return Reading{Name: "RSA", ParamSet: raw, Primitive: "public_key", OK: true}
	}
	if strings.Contains(key, "ECDSA") {
		return Reading{Name: "ECDSA", ParamSet: raw, Primitive: "signature", OK: true}
	}
	if strings.Contains(key, "ECDH") {
		return Reading{Name: "ECDH", ParamSet: raw, Primitive: "key_exchange", OK: true}
	}
	if strings.HasPrefix(key, "AES") {
		return Reading{Name: "AES", ParamSet: raw, Primitive: "symmetric", OK: true}
	}
	if strings.HasPrefix(key, "SHA3") {
		return Reading{Name: raw, ParamSet: raw, Primitive: "hash", OK: true}
	}
	if strings.HasPrefix(key, "SHA") {
		return Reading{Name: canonicalSHA(key), ParamSet: canonicalSHA(key), Primitive: "hash", OK: true}
	}
	// Visible but not in the table: keep the stated name.
	return Reading{Name: raw, ParamSet: raw, Primitive: "unknown", OK: true}
}

// ReadCurve maps a curve literal or selector onto a parameter set.
func ReadCurve(literal string) string {
	key := compact(literal)
	if i := strings.LastIndex(key, "NIST"); i >= 0 {
		key = key[i:]
	}
	switch key {
	case "P256", "SECP256R1", "PRIME256V1", "NISTP256", "SECP256":
		return "P-256"
	case "P384", "SECP384R1", "NISTP384", "SECP384":
		return "P-384"
	case "P521", "SECP521R1", "NISTP521", "SECP521":
		return "P-521"
	case "ED25519":
		return "Ed25519"
	case "ED448":
		return "Ed448"
	case "X25519", "CURVE25519":
		return "X25519"
	case "X448":
		return "X448"
	}
	seg := lastSeg(literal)
	if seg != "" && seg != literal {
		return ReadCurve(seg)
	}
	return ""
}

// KeyBits formats a stated key size. family is RSA, DSA, DH, or AES.
func KeyBits(family, bits string) string {
	bits = strings.TrimSpace(bits)
	if bits == "" {
		return family
	}
	if family == "" {
		return bits
	}
	return family + "-" + bits
}

func readTransformation(raw string) (Reading, bool) {
	if !strings.Contains(raw, "/") {
		return Reading{}, false
	}
	parts := strings.Split(raw, "/")
	algo := strings.ToUpper(strings.TrimSpace(parts[0]))
	mode := ""
	if len(parts) > 1 {
		mode = strings.ToUpper(strings.TrimSpace(parts[1]))
	}
	switch algo {
	case "AES":
		name := "AES"
		param := "AES"
		if mode != "" {
			name = "AES-" + mode
			param = "AES/" + mode
			if mode == "GCM" || mode == "CCM" {
				name = "AES-" + mode
			}
		}
		if name == "AES-GCM" {
			return Reading{Name: "AES-GCM", ParamSet: param, Primitive: "symmetric", OK: true}, true
		}
		return Reading{Name: name, ParamSet: param, Primitive: "symmetric", OK: true}, true
	case "RSA":
		return Reading{Name: "RSA", ParamSet: raw, Primitive: "encryption", OK: true}, true
	case "DESEDE", "TRIPLEDES", "DES3":
		return Reading{Name: "3DES", ParamSet: raw, Primitive: "symmetric", OK: true}, true
	case "CHACHA20":
		return Reading{Name: "ChaCha20", ParamSet: raw, Primitive: "symmetric", OK: true}, true
	}
	return Reading{Name: algo, ParamSet: raw, Primitive: "symmetric", OK: true}, true
}

func canonicalSHA(key string) string {
	switch {
	case strings.Contains(key, "512224") || strings.Contains(key, "512/224"):
		return "SHA-512/224"
	case strings.Contains(key, "512256"):
		return "SHA-512/256"
	case strings.Contains(key, "512"):
		return "SHA-512"
	case strings.Contains(key, "384"):
		return "SHA-384"
	case strings.Contains(key, "256"):
		return "SHA-256"
	case strings.Contains(key, "224"):
		return "SHA-224"
	case strings.Contains(key, "1") && !strings.Contains(key, "3"):
		return "SHA-1"
	}
	return "SHA"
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

var (
	mlkem     = regexp.MustCompile(`(?i)ML-?KEM-?(512|768|1024)`)
	mldsa     = regexp.MustCompile(`(?i)ML-?DSA-?(44|65|87)`)
	withRSA   = regexp.MustCompile(`(?i)(SHA-?\d+|MD5|SHA3-?\d+)withRSA`)
	withECDSA = regexp.MustCompile(`(?i)(SHA-?\d+|SHA3-?\d+)withECDSA`)
)

// namedAlgorithms is QCBOM's literal-name table for call arguments.
var namedAlgorithms = map[string]Reading{
	"MD5":              {Name: "MD5", ParamSet: "MD5", Primitive: "hash", OK: true},
	"MD2":              {Name: "MD2", ParamSet: "MD2", Primitive: "hash", OK: true},
	"SHA1":             {Name: "SHA-1", ParamSet: "SHA-1", Primitive: "hash", OK: true},
	"SHA224":           {Name: "SHA-224", ParamSet: "SHA-224", Primitive: "hash", OK: true},
	"SHA256":           {Name: "SHA-256", ParamSet: "SHA-256", Primitive: "hash", OK: true},
	"SHA384":           {Name: "SHA-384", ParamSet: "SHA-384", Primitive: "hash", OK: true},
	"SHA512":           {Name: "SHA-512", ParamSet: "SHA-512", Primitive: "hash", OK: true},
	"SHA3224":          {Name: "SHA3-224", ParamSet: "SHA3-224", Primitive: "hash", OK: true},
	"SHA3256":          {Name: "SHA3-256", ParamSet: "SHA3-256", Primitive: "hash", OK: true},
	"SHA3384":          {Name: "SHA3-384", ParamSet: "SHA3-384", Primitive: "hash", OK: true},
	"SHA3512":          {Name: "SHA3-512", ParamSet: "SHA3-512", Primitive: "hash", OK: true},
	"SHAKE128":         {Name: "SHAKE128", ParamSet: "SHAKE128", Primitive: "hash", OK: true},
	"SHAKE256":         {Name: "SHAKE256", ParamSet: "SHAKE256", Primitive: "hash", OK: true},
	"BLAKE2B":          {Name: "BLAKE2", ParamSet: "BLAKE2b", Primitive: "hash", OK: true},
	"BLAKE2S":          {Name: "BLAKE2", ParamSet: "BLAKE2s", Primitive: "hash", OK: true},
	"RSA":              {Name: "RSA", ParamSet: "RSA", Primitive: "public_key", OK: true},
	"RS256":            {Name: "RS256", ParamSet: "RSA", Primitive: "signature", OK: true},
	"RS384":            {Name: "RS384", ParamSet: "RSA", Primitive: "signature", OK: true},
	"RS512":            {Name: "RS512", ParamSet: "RSA", Primitive: "signature", OK: true},
	"PS256":            {Name: "PS256", ParamSet: "RSA-PSS", Primitive: "signature", OK: true},
	"PS384":            {Name: "PS384", ParamSet: "RSA-PSS", Primitive: "signature", OK: true},
	"PS512":            {Name: "PS512", ParamSet: "RSA-PSS", Primitive: "signature", OK: true},
	"ES256":            {Name: "ES256", ParamSet: "P-256", Primitive: "signature", OK: true},
	"ES384":            {Name: "ES384", ParamSet: "P-384", Primitive: "signature", OK: true},
	"ES512":            {Name: "ES512", ParamSet: "P-521", Primitive: "signature", OK: true},
	"HS256":            {Name: "HS256", ParamSet: "HMAC-SHA256", Primitive: "mac", OK: true},
	"HS384":            {Name: "HS384", ParamSet: "HMAC-SHA384", Primitive: "mac", OK: true},
	"HS512":            {Name: "HS512", ParamSet: "HMAC-SHA512", Primitive: "mac", OK: true},
	"EDDSA":            {Name: "EdDSA", ParamSet: "EdDSA", Primitive: "signature", OK: true},
	"ED25519":          {Name: "Ed25519", ParamSet: "Ed25519", Primitive: "signature", OK: true},
	"ED448":            {Name: "Ed448", ParamSet: "Ed448", Primitive: "signature", OK: true},
	"X25519":           {Name: "X25519", ParamSet: "X25519", Primitive: "key_exchange", OK: true},
	"X448":             {Name: "X448", ParamSet: "X448", Primitive: "key_exchange", OK: true},
	"EC":               {Name: "ECDSA", ParamSet: "EC", Primitive: "key_generation", OK: true},
	"ECDSA":            {Name: "ECDSA", ParamSet: "ECDSA", Primitive: "signature", OK: true},
	"ECDH":             {Name: "ECDH", ParamSet: "ECDH", Primitive: "key_exchange", OK: true},
	"DSA":              {Name: "DSA", ParamSet: "DSA", Primitive: "signature", OK: true},
	"DH":               {Name: "DH", ParamSet: "DH", Primitive: "key_exchange", OK: true},
	"DIFFIEHELLMAN":    {Name: "DH", ParamSet: "DH", Primitive: "key_exchange", OK: true},
	"AES":              {Name: "AES", ParamSet: "AES", Primitive: "symmetric", OK: true},
	"AESGCM":           {Name: "AES-GCM", ParamSet: "AES-GCM", Primitive: "symmetric", OK: true},
	"AES128GCM":        {Name: "AES-GCM", ParamSet: "AES-128-GCM", Primitive: "symmetric", OK: true},
	"AES256GCM":        {Name: "AES-GCM", ParamSet: "AES-256-GCM", Primitive: "symmetric", OK: true},
	"AESCBC":           {Name: "AES-CBC", ParamSet: "AES-CBC", Primitive: "symmetric", OK: true},
	"AES128CBC":        {Name: "AES-CBC", ParamSet: "AES-128-CBC", Primitive: "symmetric", OK: true},
	"AES256CBC":        {Name: "AES-CBC", ParamSet: "AES-256-CBC", Primitive: "symmetric", OK: true},
	"CHACHA20POLY1305": {Name: "ChaCha20-Poly1305", ParamSet: "ChaCha20-Poly1305", Primitive: "symmetric", OK: true},
	"FERNET":           {Name: "Fernet", ParamSet: "Fernet", Primitive: "symmetric", OK: true},
	"PBKDF2":           {Name: "PBKDF2", ParamSet: "PBKDF2", Primitive: "kdf", OK: true},
	"SCRYPT":           {Name: "scrypt", ParamSet: "scrypt", Primitive: "kdf", OK: true},
	"HKDF":             {Name: "HKDF", ParamSet: "HKDF", Primitive: "kdf", OK: true},
	"BCRYPT":           {Name: "bcrypt", ParamSet: "bcrypt", Primitive: "kdf", OK: true},
	"ARGON2":           {Name: "Argon2", ParamSet: "Argon2", Primitive: "kdf", OK: true},
	"ARGON2ID":         {Name: "Argon2", ParamSet: "Argon2id", Primitive: "kdf", OK: true},
	"TLS":              {Name: "TLS", ParamSet: "TLS", Primitive: "protocol", OK: true},
	"MLKEM":            {Name: "ML-KEM", ParamSet: "ML-KEM", Primitive: "kem", OK: true},
	"MLDSA":            {Name: "ML-DSA", ParamSet: "ML-DSA", Primitive: "signature", OK: true},
}
