package nist_pqc

import (
	"strings"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
)

func TestEvaluateRSANotReady(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "RS256", Primitive: "signature", ParamSet: "RSA-2048"})
	if v.Readiness != rules.VerdictNotPQCReady {
		t.Fatalf("got %s, want %s", v.Readiness, rules.VerdictNotPQCReady)
	}
	if len(v.ComplianceTags) != 0 {
		t.Fatalf("MVP must leave compliance_tags empty, got %#v", v.ComplianceTags)
	}
	if !strings.Contains(v.Title, "RS256") || !strings.Contains(v.Rationale, "migration debt") {
		t.Fatalf("expected inventory framing, title=%q rationale=%q", v.Title, v.Rationale)
	}
}

func TestEvaluateMLKEMReady(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "ML-KEM", Primitive: "key_exchange", ParamSet: "ML-KEM-768"})
	if v.Readiness != rules.VerdictPQCReady {
		t.Fatalf("got %s, want %s", v.Readiness, rules.VerdictPQCReady)
	}
	if !strings.Contains(v.Title, "ML-KEM-768") {
		t.Fatalf("parameter set should stay visible, title=%q", v.Title)
	}
}

func TestEvaluateUnknown(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "CustomBlob", Primitive: "unknown"})
	if v.Readiness != rules.VerdictUnknown {
		t.Fatalf("got %s, want %s", v.Readiness, rules.VerdictUnknown)
	}
}

func TestEvaluateAESInformational(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "AES-GCM", Primitive: "symmetric", ParamSet: "AES/GCM"})
	if v.Readiness != rules.VerdictInformational {
		t.Fatalf("got %s, want %s", v.Readiness, rules.VerdictInformational)
	}
}

func TestEvaluateJOSEAndOKP(t *testing.T) {
	r := New()
	for _, name := range []string{"RS256", "ES256", "PS256", "EdDSA", "Ed25519", "Ed448", "X25519", "X448"} {
		v := r.Evaluate(rules.Fact{CryptoName: name, Primitive: "signature"})
		if v.Readiness != rules.VerdictNotPQCReady {
			t.Fatalf("%s => %s want not_pqc_ready", name, v.Readiness)
		}
	}
	hs := r.Evaluate(rules.Fact{CryptoName: "HS256", Primitive: "mac"})
	if hs.Readiness != rules.VerdictInformational {
		t.Fatalf("HS256 => %s want informational", hs.Readiness)
	}
}

func TestEvaluateMLDSANotClassicalDSA(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "ML-DSA-65", Primitive: "signature"})
	if v.Readiness != rules.VerdictPQCReady {
		t.Fatalf("ML-DSA-65 => %s want pqc_ready", v.Readiness)
	}
	if !strings.Contains(v.Title, "ML-DSA-65") {
		t.Fatalf("title should keep ML-DSA-65, got %q", v.Title)
	}
	slh := r.Evaluate(rules.Fact{CryptoName: "SLH-DSA-SHA2-128f", Primitive: "signature"})
	if slh.Readiness != rules.VerdictPQCReady {
		t.Fatalf("SLH-DSA => %s", slh.Readiness)
	}
}

func TestEvaluateParameterSetsStayDistinct(t *testing.T) {
	r := New()
	a := r.Evaluate(rules.Fact{CryptoName: "ML-KEM-512", Primitive: "kem"})
	b := r.Evaluate(rules.Fact{CryptoName: "ML-KEM-1024", Primitive: "kem"})
	if a.Title == b.Title {
		t.Fatalf("parameter sets collapsed: %q", a.Title)
	}
	if !strings.Contains(a.Title, "ML-KEM-512") || !strings.Contains(b.Title, "ML-KEM-1024") {
		t.Fatalf("titles %q / %q", a.Title, b.Title)
	}
}

func TestEvaluateEarlierNames(t *testing.T) {
	r := New()
	for _, name := range []string{"Kyber768", "Dilithium2"} {
		v := r.Evaluate(rules.Fact{CryptoName: name, Primitive: "unknown"})
		if v.Readiness != rules.VerdictPQCReady {
			t.Fatalf("%s => %s want pqc_ready", name, v.Readiness)
		}
		if !strings.Contains(strings.ToLower(v.Rationale), "earlier name") {
			t.Fatalf("%s rationale should mention earlier name: %q", name, v.Rationale)
		}
	}
}

func TestEvaluateHybridIsTransition(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "X25519MLKEM768", Primitive: "key_exchange"})
	if v.Readiness != rules.VerdictConditionallyReady {
		t.Fatalf("hybrid => %s want conditionally_ready", v.Readiness)
	}
	if v.Readiness == rules.VerdictPQCReady {
		t.Fatal("hybrid must not be labeled as finished PQC")
	}
	low := strings.ToLower(v.Title + " " + v.Rationale)
	if !strings.Contains(low, "classical") || !strings.Contains(low, "transition") {
		t.Fatalf("hybrid framing missing: title=%q rationale=%q", v.Title, v.Rationale)
	}
	if strings.Contains(low, "urgent") && !strings.Contains(low, "not an urgent") {
		t.Fatalf("hybrid must not be framed as urgent risk: %q", v.Rationale)
	}
}

func TestEvaluateSymmetricCatalog(t *testing.T) {
	r := New()
	for _, fact := range []rules.Fact{
		{CryptoName: "SHA-256", Primitive: "hash"},
		{CryptoName: "HMAC", Primitive: "mac", ParamSet: "HMAC-SHA256"},
		{CryptoName: "HKDF", Primitive: "kdf"},
		{CryptoName: "PBKDF2", Primitive: "kdf"},
		{CryptoName: "scrypt", Primitive: "kdf"},
		{CryptoName: "AES-CBC", Primitive: "symmetric"},
		{CryptoName: "ChaCha20-Poly1305", Primitive: "symmetric"},
		{CryptoName: "TLS", Primitive: "protocol"},
	} {
		v := r.Evaluate(fact)
		if v.Readiness != rules.VerdictInformational {
			t.Fatalf("%s => %s want informational", fact.CryptoName, v.Readiness)
		}
	}
}

func TestRulesetIdentity(t *testing.T) {
	r := New()
	if r.ID() != "nist_pqc" {
		t.Fatalf("id=%s", r.ID())
	}
	if r.Version() == "" {
		t.Fatal("version empty")
	}
}
