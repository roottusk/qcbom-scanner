package discovery_test

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// internal/discovery -> scanner/testdata/fixtures
	root := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures")
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func scanFixture(t *testing.T, name string) []discovery.Evidence {
	t.Helper()
	root := filepath.Join(fixturesRoot(t), name)
	ev, err := discovery.Run(root, detect.All())
	if err != nil {
		t.Fatalf("scan %s: %v", name, err)
	}
	return ev
}

func hasCrypto(ev []discovery.Evidence, name string) bool {
	for _, e := range ev {
		if e.CryptoName == name {
			return true
		}
	}
	return false
}

func hasPathContaining(ev []discovery.Evidence, substr string) bool {
	for _, e := range ev {
		p := filepath.ToSlash(e.Location.Path)
		if strings.Contains(p, substr) || filepath.Base(p) == substr {
			return true
		}
	}
	return false
}

func TestFixturePythonRSA(t *testing.T) {
	ev := scanFixture(t, "python-rsa")
	if len(ev) < 2 {
		t.Fatalf("expected at least 2 evidences, got %d: %+v", len(ev), ev)
	}
	if !hasCrypto(ev, "RSA") {
		t.Fatalf("expected RSA evidence, got %#v", names(ev))
	}
	if !hasCrypto(ev, "ECDSA") {
		t.Fatalf("expected ECDSA evidence, got %#v", names(ev))
	}
	if !hasPathContaining(ev, "keys.py") {
		t.Fatal("expected keys.py in locations")
	}

	r := nistpqc.New()
	foundNotReady := false
	for _, e := range ev {
		v := r.Evaluate(e.ToFact())
		if e.CryptoName == "RSA" || e.CryptoName == "ECDSA" {
			if v.Readiness != rules.VerdictNotPQCReady {
				t.Fatalf("%s verdict=%s want not_pqc_ready", e.CryptoName, v.Readiness)
			}
			foundNotReady = true
		}
	}
	if !foundNotReady {
		t.Fatal("expected at least one not_pqc_ready verdict")
	}
}

func TestFixtureJavaTLS(t *testing.T) {
	ev := scanFixture(t, "java-tls")
	if len(ev) < 2 {
		t.Fatalf("expected at least 2 evidences, got %d", len(ev))
	}
	if !hasCrypto(ev, "RSA") {
		t.Fatalf("expected RSA, got %#v", names(ev))
	}
	if !hasCrypto(ev, "AES-GCM") {
		t.Fatalf("expected AES-GCM, got %#v", names(ev))
	}
	if !hasPathContaining(ev, "TlsHelper.java") {
		t.Fatal("expected TlsHelper.java")
	}

	r := nistpqc.New()
	for _, e := range ev {
		v := r.Evaluate(e.ToFact())
		switch e.CryptoName {
		case "RSA", "ECDSA":
			if v.Readiness != rules.VerdictNotPQCReady {
				t.Fatalf("%s => %s", e.CryptoName, v.Readiness)
			}
		case "AES-GCM":
			if v.Readiness != rules.VerdictInformational {
				t.Fatalf("AES-GCM => %s want informational", v.Readiness)
			}
		}
	}
}

func TestFixtureTSJWT(t *testing.T) {
	ev := scanFixture(t, "ts-jwt")
	if len(ev) < 2 {
		t.Fatalf("expected at least 2 evidences, got %d %#v", len(ev), names(ev))
	}
	if !hasCrypto(ev, "RS256") {
		t.Fatalf("expected RS256, got %#v", names(ev))
	}
	if !hasPathContaining(ev, "auth.ts") {
		t.Fatal("expected auth.ts")
	}

	r := nistpqc.New()
	ok := false
	for _, e := range ev {
		if e.CryptoName == "RS256" {
			v := r.Evaluate(e.ToFact())
			if v.Readiness != rules.VerdictNotPQCReady {
				t.Fatalf("RS256 => %s", v.Readiness)
			}
			ok = true
		}
	}
	if !ok {
		t.Fatal("missing RS256 verdict check")
	}
}

func TestFixtureGoCrypto(t *testing.T) {
	ev := scanFixture(t, "go-crypto")
	if len(ev) < 3 {
		t.Fatalf("expected at least 3 evidences, got %d %#v", len(ev), names(ev))
	}
	if !hasCrypto(ev, "RSA") {
		t.Fatalf("expected RSA, got %#v", names(ev))
	}
	if !hasCrypto(ev, "ECDSA") {
		t.Fatalf("expected ECDSA, got %#v", names(ev))
	}
	if !hasCrypto(ev, "TLS") {
		t.Fatalf("expected TLS, got %#v", names(ev))
	}
	if !hasPathContaining(ev, "rsa_sign.go") {
		t.Fatal("expected rsa_sign.go")
	}
	if !hasPathContaining(ev, "ecdsa_sign.go") {
		t.Fatal("expected ecdsa_sign.go")
	}
	if !hasPathContaining(ev, "tls_server.go") {
		t.Fatal("expected tls_server.go")
	}

	r := nistpqc.New()
	foundNotReady := false
	for _, e := range ev {
		v := r.Evaluate(e.ToFact())
		switch e.CryptoName {
		case "RSA", "ECDSA":
			if v.Readiness != rules.VerdictNotPQCReady {
				t.Fatalf("%s => %s want not_pqc_ready", e.CryptoName, v.Readiness)
			}
			foundNotReady = true
		}
	}
	if !foundNotReady {
		t.Fatal("expected at least one not_pqc_ready verdict for RSA/ECDSA")
	}
}

func TestFixtureCSharpCrypto(t *testing.T) {
	ev := scanFixture(t, "csharp-crypto")
	if len(ev) < 5 {
		t.Fatalf("expected at least 5 evidences, got %d %#v", len(ev), names(ev))
	}
	for _, name := range []string{"RSA", "ECDSA", "AES-GCM", "SHA-256", "HMAC", "ECDH"} {
		if !hasCrypto(ev, name) {
			t.Fatalf("expected %s, got %#v", name, names(ev))
		}
	}
	if !hasPathContaining(ev, "RsaSign.cs") {
		t.Fatal("expected RsaSign.cs")
	}
	if !hasPathContaining(ev, "EcdsaSign.cs") {
		t.Fatal("expected EcdsaSign.cs")
	}
	if !hasPathContaining(ev, "AesEncrypt.cs") {
		t.Fatal("expected AesEncrypt.cs")
	}

	r := nistpqc.New()
	foundNotReady := false
	foundInfo := false
	for _, e := range ev {
		v := r.Evaluate(e.ToFact())
		switch e.CryptoName {
		case "RSA", "ECDSA", "ECDH", "DSA":
			if v.Readiness != rules.VerdictNotPQCReady {
				t.Fatalf("%s => %s want not_pqc_ready", e.CryptoName, v.Readiness)
			}
			foundNotReady = true
		case "AES", "AES-GCM", "SHA-256", "HMAC", "BouncyCastle":
			if v.Readiness != rules.VerdictInformational {
				t.Fatalf("%s => %s want informational", e.CryptoName, v.Readiness)
			}
			foundInfo = true
		}
	}
	if !foundNotReady {
		t.Fatal("expected at least one not_pqc_ready verdict for RSA/ECDSA/ECDH")
	}
	if !foundInfo {
		t.Fatal("expected at least one informational verdict for AES/SHA/HMAC/library")
	}
	if !hasCrypto(ev, "BouncyCastle") {
		t.Fatalf("expected BouncyCastle lockfile/manifest hint, got %#v", names(ev))
	}
}

func TestFixtureMixedLockfile(t *testing.T) {
	ev := scanFixture(t, "mixed-lockfile")
	if len(ev) < 2 {
		t.Fatalf("expected lockfile hints, got %d %#v", len(ev), names(ev))
	}
	for _, e := range ev {
		if e.Surface != discovery.SurfaceLockfile {
			t.Fatalf("expected lockfile surface, got %s for %s", e.Surface, e.ID)
		}
		if e.Confidence != "low" {
			t.Fatalf("lockfile hints should be low confidence, got %s", e.Confidence)
		}
	}
	if !hasCrypto(ev, "JWT") && !hasCrypto(ev, "cryptography") && !hasCrypto(ev, "BouncyCastle") {
		t.Fatalf("expected crypto dep hints, got %#v", names(ev))
	}
}

func TestFixtureCleanNoCrypto(t *testing.T) {
	ev := scanFixture(t, "clean-nocrrypto")
	if len(ev) != 0 {
		t.Fatalf("expected no evidence on clean fixture, got %d: %#v", len(ev), ev)
	}
}

func TestRunEmptyDetectors(t *testing.T) {
	ev, err := discovery.Run(fixturesRoot(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 0 {
		t.Fatalf("want empty, got %d", len(ev))
	}
}

func names(ev []discovery.Evidence) []string {
	out := make([]string, len(ev))
	for i, e := range ev {
		out[i] = e.CryptoName
	}
	return out
}
