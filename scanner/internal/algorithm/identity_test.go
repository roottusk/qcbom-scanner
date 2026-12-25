package algorithm

import "testing"

func TestIdentifyJOSEAndOKP(t *testing.T) {
	cases := []struct {
		name, param, family, wantName, wantParam string
		role                                     Role
	}{
		{"RS256", "RSA", string(FamilySignature), "RS256", "RSA", RoleClassicalPublicKey},
		{"ES256", "ECDSA", string(FamilySignature), "ES256", "P-256", RoleClassicalPublicKey},
		{"PS256", "", string(FamilySignature), "PS256", "RSA-PSS", RoleClassicalPublicKey},
		{"EdDSA", "Ed25519", string(FamilySignature), "EdDSA", "Ed25519", RoleClassicalPublicKey},
		{"Ed25519", "", string(FamilyCurve), "Ed25519", "Ed25519", RoleClassicalPublicKey},
		{"Ed448", "", string(FamilyCurve), "Ed448", "Ed448", RoleClassicalPublicKey},
		{"X25519", "", string(FamilyKeyEstablishment), "X25519", "X25519", RoleClassicalPublicKey},
		{"X448", "", string(FamilyKeyEstablishment), "X448", "X448", RoleClassicalPublicKey},
	}
	for _, tc := range cases {
		id := Identify(tc.name, tc.param, "signature")
		if string(id.Family) != tc.family || id.Name != tc.wantName || id.ParameterSet != tc.wantParam || id.Role != tc.role {
			t.Fatalf("%s/%s => %+v", tc.name, tc.param, id)
		}
		if !id.JOSE && (tc.name == "RS256" || tc.name == "ES256" || tc.name == "PS256" || tc.name == "EdDSA") {
			t.Fatalf("%s should be marked JOSE", tc.name)
		}
	}
}

func TestIdentifyPQCParameterSetsStayDistinct(t *testing.T) {
	a := Identify("ML-KEM", "ML-KEM-768", "key_exchange")
	b := Identify("ML-KEM-1024", "", "kem")
	if a.ParameterSet != "ML-KEM-768" || b.ParameterSet != "ML-KEM-1024" {
		t.Fatalf("kem params: %q vs %q", a.ParameterSet, b.ParameterSet)
	}
	if a.Name != "ML-KEM" || a.Family != FamilyKEM || a.Role != RoleNISTPQC {
		t.Fatalf("ML-KEM identity %+v", a)
	}

	d44 := Identify("ML-DSA-44", "", "signature")
	d87 := Identify("ML-DSA", "ML-DSA-87", "signature")
	if d44.ParameterSet != "ML-DSA-44" || d87.ParameterSet != "ML-DSA-87" {
		t.Fatalf("mldsa params: %q vs %q", d44.ParameterSet, d87.ParameterSet)
	}
	if d44.Role != RoleNISTPQC {
		t.Fatalf("ML-DSA-44 should not be classified as classical DSA: %+v", d44)
	}

	s := Identify("SLH-DSA-SHA2-128s", "", "signature")
	f := Identify("SLH-DSA", "SLH-DSA-SHAKE-256f", "signature")
	if s.ParameterSet != "SLH-DSA-SHA2-128s" || f.ParameterSet != "SLH-DSA-SHAKE-256f" {
		t.Fatalf("slh params: %q vs %q", s.ParameterSet, f.ParameterSet)
	}
}

func TestIdentifyEarlierPQCNames(t *testing.T) {
	k := Identify("Kyber768", "", "kem")
	if k.EarlierName != "Kyber" || k.Name != "ML-KEM" || k.ParameterSet != "Kyber768" {
		t.Fatalf("Kyber768 => %+v", k)
	}
	d := Identify("Dilithium3", "", "signature")
	if d.EarlierName != "Dilithium" || d.Name != "ML-DSA" || d.ParameterSet != "Dilithium3" {
		t.Fatalf("Dilithium3 => %+v", d)
	}
}

func TestIdentifyHybridKeepsClassicalPart(t *testing.T) {
	id := Identify("X25519MLKEM768", "", "key_exchange")
	if id.Role != RoleHybridTransition {
		t.Fatalf("role=%s", id.Role)
	}
	if id.ClassicalPart != "X25519" || id.PQCPart != "ML-KEM-768" {
		t.Fatalf("hybrid parts %+v", id)
	}
	p := Identify("SecP256r1MLKEM768", "", "kem")
	if p.ClassicalPart != "P-256" || p.PQCPart != "ML-KEM-768" {
		t.Fatalf("secp hybrid %+v", p)
	}
}

func TestIdentifySymmetricFamilies(t *testing.T) {
	cases := []struct {
		name   string
		family Family
	}{
		{"SHA-256", FamilyHash},
		{"SHA3-256", FamilyHash},
		{"HMAC", FamilyMAC},
		{"HKDF", FamilyKDF},
		{"PBKDF2", FamilyPasswordHash},
		{"Argon2", FamilyPasswordHash},
		{"AES-CBC", FamilyAES},
		{"AES-GCM", FamilyAEAD},
		{"ChaCha20-Poly1305", FamilyAEAD},
		{"RSA", FamilyRSA},
		{"SHA256withRSA", FamilySignature},
		{"P-384", FamilyCurve},
	}
	for _, tc := range cases {
		id := Identify(tc.name, "", "")
		if id.Family != tc.family {
			t.Fatalf("%s family=%s want %s (%+v)", tc.name, id.Family, tc.family, id)
		}
	}
}

func TestIdentifyDoesNotTreatMLDSAAsDSA(t *testing.T) {
	id := Identify("ML-DSA", "", "signature")
	if id.Role != RoleNISTPQC || id.Name != "ML-DSA" {
		t.Fatalf("ML-DSA => %+v", id)
	}
	classical := Identify("DSA", "", "signature")
	if classical.Role != RoleClassicalPublicKey {
		t.Fatalf("DSA => %+v", classical)
	}
}
