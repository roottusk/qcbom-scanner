package nist_pqc

import (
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
}

func TestEvaluateMLKEMReady(t *testing.T) {
	r := New()
	v := r.Evaluate(rules.Fact{CryptoName: "ML-KEM", Primitive: "key_exchange", ParamSet: "ML-KEM-768"})
	if v.Readiness != rules.VerdictPQCReady {
		t.Fatalf("got %s, want %s", v.Readiness, rules.VerdictPQCReady)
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

func TestRulesetIdentity(t *testing.T) {
	r := New()
	if r.ID() != "nist_pqc" {
		t.Fatalf("id=%s", r.ID())
	}
	if r.Version() == "" {
		t.Fatal("version empty")
	}
}
