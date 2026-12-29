package cbom

import (
	"regexp"
	"strings"
)

// CycloneDX primitive enum values used by this writer.
const (
	primMAC         = "mac"
	primBlockCipher = "block-cipher"
	primStream      = "stream-cipher"
	primSignature   = "signature"
	primHash        = "hash"
	primPKE         = "pke"
	primXOF         = "xof"
	primKDF         = "kdf"
	primKeyAgree    = "key-agree"
	primKEM         = "kem"
	primAE          = "ae"
	primOther       = "other"
	primUnknown     = "unknown"
)

var (
	mlkemLevel = regexp.MustCompile(`(?i)(?:ML-?KEM|KYBER)[-_ ]?(512|768|1024)`)
	mldsaLevel = regexp.MustCompile(`(?i)(?:ML-?DSA)[-_ ]?(44|65|87)`)
	dilithium  = regexp.MustCompile(`(?i)DILITHIUM[-_ ]?([235])`)
	slhLevel   = regexp.MustCompile(`(?i)(?:SLH-?DSA|SPHINCS\+?)[-_ ]?(?:SHA2|SHAKE)?[-_ ]?(128|192|256)`)
)

// cyclonePrimitive maps a detector primitive (and algorithm name) onto the
// CycloneDX primitive enum. key_generation is not a primitive; the caller
// records that use in cryptoFunctions.
func cyclonePrimitive(name, primitive string) string {
	p := strings.ToLower(strings.TrimSpace(primitive))
	n := strings.ToUpper(strings.TrimSpace(name))

	switch p {
	case "hash":
		if strings.Contains(n, "SHAKE") {
			return primXOF
		}
		return primHash
	case "mac":
		return primMAC
	case "kdf":
		return primKDF
	case "signature":
		return primSignature
	case "key_exchange":
		if strings.Contains(n, "ML-KEM") || strings.Contains(n, "MLKEM") || strings.Contains(n, "KYBER") {
			return primKEM
		}
		return primKeyAgree
	case "kem":
		return primKEM
	case "symmetric":
		return symmetricPrimitive(n)
	case "public_key", "encryption":
		if strings.Contains(n, "RSA") {
			return primPKE
		}
		return primOther
	case "protocol", "library", "other":
		return primOther
	case "key_generation":
		return primitiveForKeygen(n)
	case "unknown", "":
		return primitiveForName(n)
	default:
		if isCyclonePrimitive(p) {
			return p
		}
		return primitiveForName(n)
	}
}

func primitiveForKeygen(name string) string {
	return primitiveForName(name)
}

func primitiveForName(name string) string {
	switch {
	case name == "":
		return primUnknown
	case strings.Contains(name, "ML-KEM") || strings.Contains(name, "MLKEM") || strings.Contains(name, "KYBER"):
		return primKEM
	case strings.Contains(name, "ML-DSA") || strings.Contains(name, "MLDSA") || strings.Contains(name, "SLH-DSA") || strings.Contains(name, "SPHINCS") || strings.Contains(name, "DILITHIUM"):
		return primSignature
	case name == "RSA" || strings.HasPrefix(name, "RSA-") || strings.Contains(name, "WITHRSA"):
		return primPKE
	case strings.Contains(name, "ECDSA") || strings.HasPrefix(name, "ES") || strings.Contains(name, "ED25519") || strings.Contains(name, "ED448") || name == "EDDSA" || name == "DSA":
		return primSignature
	case strings.Contains(name, "ECDH") || strings.Contains(name, "X25519") || strings.Contains(name, "X448") || name == "DH" || strings.Contains(name, "DIFFIE"):
		return primKeyAgree
	case strings.Contains(name, "SHAKE"):
		return primXOF
	case strings.HasPrefix(name, "SHA") || name == "MD5" || name == "MD2" || strings.Contains(name, "BLAKE"):
		return primHash
	case strings.Contains(name, "HMAC") || strings.HasPrefix(name, "HS"):
		return primMAC
	case strings.Contains(name, "PBKDF") || strings.Contains(name, "HKDF") || strings.Contains(name, "BCRYPT") || strings.Contains(name, "SCRYPT") || strings.Contains(name, "ARGON"):
		return primKDF
	case strings.Contains(name, "AES") || strings.Contains(name, "CHACHA") || name == "3DES" || name == "DES":
		return symmetricPrimitive(name)
	default:
		return primUnknown
	}
}

func symmetricPrimitive(name string) string {
	switch {
	case strings.Contains(name, "GCM") || strings.Contains(name, "CCM") || strings.Contains(name, "POLY1305") || strings.Contains(name, "SIV"):
		return primAE
	case strings.Contains(name, "CHACHA") || strings.Contains(name, "SALSA"):
		return primStream
	default:
		return primBlockCipher
	}
}

func isCyclonePrimitive(p string) bool {
	switch p {
	case "drbg", primMAC, primBlockCipher, primStream, primSignature, primHash, primPKE, primXOF, primKDF, primKeyAgree, primKEM, primAE, "combiner", "key-wrap", primOther, primUnknown:
		return true
	}
	return false
}

// cryptoFunctionsFor records how the source used the algorithm.
// Key generation belongs here, not in primitive.
func cryptoFunctionsFor(primitive, name string) []string {
	switch strings.ToLower(strings.TrimSpace(primitive)) {
	case "key_generation":
		return []string{"keygen"}
	case "signature":
		return []string{"sign"}
	case "hash":
		return []string{"digest"}
	case "mac":
		return []string{"tag"}
	case "kdf":
		return []string{"keyderive"}
	case "encryption":
		return []string{"encrypt"}
	case "kem":
		return []string{"encapsulate"}
	default:
		_ = name
		return nil
	}
}

// nistQuantumSecurityLevel returns the NIST PQC category when the algorithm
// and parameter set identify it. Classical public-key algorithms are 0
// because they meet none of the NIST PQC categories. Unknown values are omitted.
func nistQuantumSecurityLevel(name, param string) *int {
	blob := name + " " + param
	if m := mlkemLevel.FindStringSubmatch(blob); m != nil {
		return intPtr(mlkemCategory(m[1]))
	}
	if m := mldsaLevel.FindStringSubmatch(blob); m != nil {
		return intPtr(mldsaCategory(m[1]))
	}
	if m := dilithium.FindStringSubmatch(blob); m != nil {
		switch m[1] {
		case "2":
			return intPtr(2)
		case "3":
			return intPtr(3)
		case "5":
			return intPtr(5)
		}
	}
	if m := slhLevel.FindStringSubmatch(blob); m != nil {
		switch m[1] {
		case "128":
			return intPtr(1)
		case "192":
			return intPtr(3)
		case "256":
			return intPtr(5)
		}
	}

	idName := strings.ToUpper(strings.TrimSpace(name))
	if isClassicalPublicKey(idName) {
		return intPtr(0)
	}
	return nil
}

func mlkemCategory(bits string) int {
	switch bits {
	case "512":
		return 1
	case "768":
		return 3
	case "1024":
		return 5
	}
	return 0
}

func mldsaCategory(set string) int {
	switch set {
	case "44":
		return 2
	case "65":
		return 3
	case "87":
		return 5
	}
	return 0
}

func isClassicalPublicKey(name string) bool {
	switch {
	case name == "RSA" || strings.HasPrefix(name, "RSA") || (strings.HasPrefix(name, "RS") && len(name) == 5) || (strings.HasPrefix(name, "PS") && len(name) == 5):
		return true
	case strings.Contains(name, "ECDSA") || strings.Contains(name, "ECDH") || name == "DSA" || name == "DH":
		return true
	case strings.Contains(name, "ED25519") || strings.Contains(name, "ED448") || name == "EDDSA":
		return true
	case strings.Contains(name, "X25519") || strings.Contains(name, "X448"):
		return true
	case strings.HasPrefix(name, "ES") && len(name) == 5:
		return true
	}
	return false
}

func intPtr(v int) *int { return &v }

// curveName returns a CycloneDX 1.6 free-form curve name when the parameter
// set identifies one.
func curveName(param string) string {
	switch compactCurve(param) {
	case "P256", "SECP256R1", "PRIME256V1":
		return "P-256"
	case "P384", "SECP384R1":
		return "P-384"
	case "P521", "SECP521R1":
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
	return ""
}

// ellipticCurve17 returns a CycloneDX 1.7 ellipticCurvesEnum value.
func ellipticCurve17(param string) string {
	switch curveName(param) {
	case "P-256":
		return "nist/P-256"
	case "P-384":
		return "nist/P-384"
	case "P-521":
		return "nist/P-521"
	case "Ed25519":
		return "other/Ed25519"
	case "Ed448":
		return "other/Ed448"
	case "X25519":
		return "other/Curve25519"
	case "X448":
		return "other/Curve448"
	}
	return ""
}

func compactCurve(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// algorithmFamily17 returns a 1.7 algorithmFamiliesEnum value, or empty.
// Bare RSA is intentionally unmapped: the scheme is not known.
func algorithmFamily17(name string) string {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "RS256", "RS384", "RS512", "SHA256WITHRSA", "SHA384WITHRSA", "SHA512WITHRSA", "SHA1WITHRSA":
		return "RSASSA-PKCS1"
	case "PS256", "PS384", "PS512":
		return "RSASSA-PSS"
	case "RSA-OAEP", "RSA-OAEP-256":
		return "RSAES-OAEP"
	case "RSA1_5", "RSA-PKCS1", "RSAES-PKCS1":
		return "RSAES-PKCS1"
	case "ECDSA", "ES256", "ES384", "ES512", "SHA256WITHECDSA", "SHA384WITHECDSA", "SHA512WITHECDSA":
		return "ECDSA"
	case "ECDH", "ECDHE", "ECDH-ES":
		return "ECDH"
	case "ED25519", "ED448", "EDDSA":
		return "EdDSA"
	case "DSA":
		return "DSA"
	case "DH", "DIFFIEHELLMAN", "DIFFIE-HELLMAN", "FFDHE":
		return "FFDH"
	case "AES", "AES-GCM", "AES/GCM", "AES-CBC", "AES-CTR", "AES-CCM", "AES-ECB", "AES-GCM-SIV":
		return "AES"
	case "SHA-1", "SHA1":
		return "SHA-1"
	case "SHA-224", "SHA224", "SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512", "SHA-512/224", "SHA-512/256":
		return "SHA-2"
	case "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256":
		return "SHA-3"
	case "CHACHA20", "CHACHA", "CHACHA20-POLY1305":
		return "ChaCha20"
	case "HMAC", "HMAC-SHA256", "HS256", "HS384", "HS512":
		return "HMAC"
	case "PBKDF2":
		return "PBKDF2"
	case "BCRYPT":
		return "bcrypt"
	case "HKDF":
		return "HKDF"
	case "MD5":
		return "MD5"
	case "MD2":
		return "MD2"
	case "3DES":
		return "3DES"
	case "BLAKE2", "BLAKE2B", "BLAKE2S":
		return "BLAKE2"
	}
	upper := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(upper, "ML-KEM") || upper == "MLKEM":
		return "ML-KEM"
	case strings.HasPrefix(upper, "ML-DSA") || upper == "MLDSA":
		return "ML-DSA"
	case strings.HasPrefix(upper, "SLH-DSA") || upper == "SLHDSA":
		return "SLH-DSA"
	case strings.HasPrefix(upper, "AES"):
		return "AES"
	case strings.HasPrefix(upper, "HMAC"):
		return "HMAC"
	}
	return ""
}
