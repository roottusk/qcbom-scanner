package algorithm

// catalog is the published-name checklist used at classification time.
// Keys are matched after compacting (case, hyphens, slashes ignored).
// Parameter-set rows such as ML-KEM-768 are handled by extractors so each
// set stays a distinct inventory identity.

var hybrids = []struct {
	keys      []string
	name      string
	classical string
	pqc       string
	earlier   string
}{
	{keys: []string{"X25519MLKEM768"}, name: "X25519MLKEM768", classical: "X25519", pqc: "ML-KEM-768"},
	{keys: []string{"SecP256r1MLKEM768", "SECP256R1MLKEM768"}, name: "SecP256r1MLKEM768", classical: "P-256", pqc: "ML-KEM-768"},
	{keys: []string{"SecP384r1MLKEM1024", "SECP384R1MLKEM1024"}, name: "SecP384r1MLKEM1024", classical: "P-384", pqc: "ML-KEM-1024"},
	{keys: []string{"X25519Kyber768Draft00"}, name: "X25519Kyber768Draft00", classical: "X25519", pqc: "Kyber768", earlier: "Kyber"},
	{keys: []string{"SecP256r1Kyber768Draft00"}, name: "SecP256r1Kyber768Draft00", classical: "P-256", pqc: "Kyber768", earlier: "Kyber"},
}

var shortNames = []string{"RSA", "DSA", "AES", "DH", "MD5", "EC"}

var catalog = []spec{
	// Hashes
	{keys: []string{"SHA-1", "SHA1"}, name: "SHA-1", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-1"},
	{keys: []string{"SHA-224", "SHA224"}, name: "SHA-224", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-224"},
	{keys: []string{"SHA-256", "SHA256"}, name: "SHA-256", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-256"},
	{keys: []string{"SHA-384", "SHA384"}, name: "SHA-384", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-384"},
	{keys: []string{"SHA-512", "SHA512"}, name: "SHA-512", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-512"},
	{keys: []string{"SHA-512/224", "SHA512/224"}, name: "SHA-512/224", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-512/224"},
	{keys: []string{"SHA-512/256", "SHA512/256"}, name: "SHA-512/256", family: FamilyHash, role: RoleInformational, defaultParam: "SHA-512/256"},
	{keys: []string{"SHA3-224"}, name: "SHA3-224", family: FamilyHash, role: RoleInformational, defaultParam: "SHA3-224"},
	{keys: []string{"SHA3-256"}, name: "SHA3-256", family: FamilyHash, role: RoleInformational, defaultParam: "SHA3-256"},
	{keys: []string{"SHA3-384"}, name: "SHA3-384", family: FamilyHash, role: RoleInformational, defaultParam: "SHA3-384"},
	{keys: []string{"SHA3-512"}, name: "SHA3-512", family: FamilyHash, role: RoleInformational, defaultParam: "SHA3-512"},
	{keys: []string{"SHAKE128"}, name: "SHAKE128", family: FamilyHash, role: RoleInformational, defaultParam: "SHAKE128"},
	{keys: []string{"SHAKE256"}, name: "SHAKE256", family: FamilyHash, role: RoleInformational, defaultParam: "SHAKE256"},
	{keys: []string{"BLAKE2b", "BLAKE2s", "BLAKE2"}, name: "BLAKE2", family: FamilyHash, role: RoleInformational},
	{keys: []string{"MD5"}, name: "MD5", family: FamilyHash, role: RoleInformational, defaultParam: "MD5"},
	{keys: []string{"MD2"}, name: "MD2", family: FamilyHash, role: RoleInformational, defaultParam: "MD2"},

	// MACs
	{keys: []string{"HMAC-SHA256", "HMACSHA256"}, name: "HMAC", family: FamilyMAC, role: RoleInformational, defaultParam: "HMAC-SHA256"},
	{keys: []string{"HMAC-SHA384", "HMACSHA384"}, name: "HMAC", family: FamilyMAC, role: RoleInformational, defaultParam: "HMAC-SHA384"},
	{keys: []string{"HMAC-SHA512", "HMACSHA512"}, name: "HMAC", family: FamilyMAC, role: RoleInformational, defaultParam: "HMAC-SHA512"},
	{keys: []string{"HMAC"}, name: "HMAC", family: FamilyMAC, role: RoleInformational},
	{keys: []string{"KMAC128", "KMAC256", "KMAC"}, name: "KMAC", family: FamilyMAC, role: RoleInformational},
	{keys: []string{"CMAC"}, name: "CMAC", family: FamilyMAC, role: RoleInformational},
	{keys: []string{"HS256"}, name: "HS256", family: FamilyMAC, role: RoleInformational, defaultParam: "HMAC-SHA256", jose: true},
	{keys: []string{"HS384"}, name: "HS384", family: FamilyMAC, role: RoleInformational, defaultParam: "HMAC-SHA384", jose: true},
	{keys: []string{"HS512"}, name: "HS512", family: FamilyMAC, role: RoleInformational, defaultParam: "HMAC-SHA512", jose: true},

	// KDFs
	{keys: []string{"HKDF-SHA256", "HKDF"}, name: "HKDF", family: FamilyKDF, role: RoleInformational},
	{keys: []string{"SP800-108", "KBKDF"}, name: "SP 800-108 KDF", family: FamilyKDF, role: RoleInformational},

	// Password hashes
	{keys: []string{"PBKDF2"}, name: "PBKDF2", family: FamilyPasswordHash, role: RoleInformational},
	{keys: []string{"bcrypt"}, name: "bcrypt", family: FamilyPasswordHash, role: RoleInformational},
	{keys: []string{"scrypt"}, name: "scrypt", family: FamilyPasswordHash, role: RoleInformational},
	{keys: []string{"Argon2id", "Argon2i", "Argon2d", "Argon2"}, name: "Argon2", family: FamilyPasswordHash, role: RoleInformational},

	// AES modes
	{keys: []string{"AES-ECB", "AES/ECB"}, name: "AES-ECB", family: FamilyAES, role: RoleInformational, defaultParam: "AES-ECB"},
	{keys: []string{"AES-CBC", "AES/CBC"}, name: "AES-CBC", family: FamilyAES, role: RoleInformational, defaultParam: "AES-CBC"},
	{keys: []string{"AES-CFB", "AES/CFB"}, name: "AES-CFB", family: FamilyAES, role: RoleInformational, defaultParam: "AES-CFB"},
	{keys: []string{"AES-OFB", "AES/OFB"}, name: "AES-OFB", family: FamilyAES, role: RoleInformational, defaultParam: "AES-OFB"},
	{keys: []string{"AES-CTR", "AES/CTR"}, name: "AES-CTR", family: FamilyAES, role: RoleInformational, defaultParam: "AES-CTR"},
	{keys: []string{"AES-XTS"}, name: "AES-XTS", family: FamilyAES, role: RoleInformational, defaultParam: "AES-XTS"},
	{keys: []string{"AES-KW", "A128KW", "A192KW", "A256KW"}, name: "AES-KW", family: FamilyAES, role: RoleInformational, jose: true},
	{keys: []string{"AES"}, name: "AES", family: FamilyAES, role: RoleInformational},

	// AEAD
	{keys: []string{"AES-GCM", "AES/GCM", "AESGCM", "A128GCM", "A192GCM", "A256GCM"}, name: "AES-GCM", family: FamilyAEAD, role: RoleInformational, defaultParam: "AES-GCM"},
	{keys: []string{"AES-CCM", "AES/CCM"}, name: "AES-CCM", family: FamilyAEAD, role: RoleInformational, defaultParam: "AES-CCM"},
	{keys: []string{"AES-GCM-SIV"}, name: "AES-GCM-SIV", family: FamilyAEAD, role: RoleInformational},
	{keys: []string{"AES-SIV"}, name: "AES-SIV", family: FamilyAEAD, role: RoleInformational},
	{keys: []string{"ChaCha20-Poly1305", "CHACHA20-POLY1305"}, name: "ChaCha20-Poly1305", family: FamilyAEAD, role: RoleInformational},
	{keys: []string{"ChaCha20", "CHACHA"}, name: "ChaCha20", family: FamilyAEAD, role: RoleInformational},
	{keys: []string{"A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512"}, name: "AES-CBC-HMAC", family: FamilyAEAD, role: RoleInformational, jose: true},

	// Curves / OKP
	{keys: []string{"P-256", "secp256r1", "prime256v1"}, name: "P-256", family: FamilyCurve, role: RoleClassicalPublicKey, defaultParam: "P-256"},
	{keys: []string{"P-384", "secp384r1"}, name: "P-384", family: FamilyCurve, role: RoleClassicalPublicKey, defaultParam: "P-384"},
	{keys: []string{"P-521", "secp521r1"}, name: "P-521", family: FamilyCurve, role: RoleClassicalPublicKey, defaultParam: "P-521"},
	{keys: []string{"Ed25519"}, name: "Ed25519", family: FamilyCurve, role: RoleClassicalPublicKey, defaultParam: "Ed25519"},
	{keys: []string{"Ed448"}, name: "Ed448", family: FamilyCurve, role: RoleClassicalPublicKey, defaultParam: "Ed448"},
	{keys: []string{"X25519"}, name: "X25519", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey, defaultParam: "X25519"},
	{keys: []string{"X448"}, name: "X448", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey, defaultParam: "X448"},

	// RSA
	{keys: []string{"RSA-OAEP-256", "RSA-OAEP"}, name: "RSA-OAEP", family: FamilyRSA, role: RoleClassicalPublicKey, jose: true},
	{keys: []string{"RSA1_5", "RSA-PKCS1"}, name: "RSAES-PKCS1", family: FamilyRSA, role: RoleClassicalPublicKey, jose: true},
	{keys: []string{"SHA256withRSA", "SHA384withRSA", "SHA512withRSA", "SHA1withRSA"}, name: "RSA", family: FamilySignature, role: RoleClassicalPublicKey},
	{keys: []string{"RSA"}, name: "RSA", family: FamilyRSA, role: RoleClassicalPublicKey},

	// JOSE / signatures
	{keys: []string{"RS256"}, name: "RS256", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "RSA", jose: true},
	{keys: []string{"RS384"}, name: "RS384", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "RSA", jose: true},
	{keys: []string{"RS512"}, name: "RS512", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "RSA", jose: true},
	{keys: []string{"PS256"}, name: "PS256", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "RSA-PSS", jose: true},
	{keys: []string{"PS384"}, name: "PS384", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "RSA-PSS", jose: true},
	{keys: []string{"PS512"}, name: "PS512", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "RSA-PSS", jose: true},
	{keys: []string{"ES256"}, name: "ES256", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "P-256", jose: true},
	{keys: []string{"ES384"}, name: "ES384", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "P-384", jose: true},
	{keys: []string{"ES512"}, name: "ES512", family: FamilySignature, role: RoleClassicalPublicKey, defaultParam: "P-521", jose: true},
	{keys: []string{"EdDSA"}, name: "EdDSA", family: FamilySignature, role: RoleClassicalPublicKey, jose: true},
	{keys: []string{"SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA"}, name: "ECDSA", family: FamilySignature, role: RoleClassicalPublicKey},
	{keys: []string{"ECDSA"}, name: "ECDSA", family: FamilySignature, role: RoleClassicalPublicKey},
	{keys: []string{"DSA"}, name: "DSA", family: FamilySignature, role: RoleClassicalPublicKey},

	// Key establishment
	{keys: []string{"ECDHE"}, name: "ECDHE", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey},
	{keys: []string{"ECDH-ES"}, name: "ECDH-ES", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey, jose: true},
	{keys: []string{"ECDH"}, name: "ECDH", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey},
	{keys: []string{"FFDHE"}, name: "FFDHE", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey},
	{keys: []string{"DH", "DiffieHellman", "DIFFIE-HELLMAN"}, name: "DH", family: FamilyKeyEstablishment, role: RoleClassicalPublicKey},

	// Protocol / library hints already emitted by detectors
	{keys: []string{"TLS"}, name: "TLS", family: FamilyProtocol, role: RoleInformational},
	{keys: []string{"JWT"}, name: "JWT", family: FamilyLibrary, role: RoleInformational},
	{keys: []string{"WebCrypto"}, name: "WebCrypto", family: FamilyLibrary, role: RoleInformational},
	{keys: []string{"cryptography"}, name: "cryptography", family: FamilyLibrary, role: RoleInformational},
	{keys: []string{"BouncyCastle"}, name: "BouncyCastle", family: FamilyLibrary, role: RoleInformational},
	{keys: []string{"crypto-js"}, name: "crypto-js", family: FamilyLibrary, role: RoleInformational},
	{keys: []string{"libsodium"}, name: "libsodium", family: FamilyLibrary, role: RoleInformational},
	{keys: []string{"node-forge"}, name: "node-forge", family: FamilyLibrary, role: RoleInformational},
}

var byCompact map[string]spec

func init() {
	byCompact = make(map[string]spec, len(catalog)*3)
	for _, sp := range catalog {
		for _, key := range sp.keys {
			ck := compact(key)
			if ck == "" {
				continue
			}
			if _, exists := byCompact[ck]; exists {
				continue
			}
			byCompact[ck] = sp
		}
	}
}
