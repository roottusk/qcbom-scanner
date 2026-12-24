package discovery_test

import (
	"path/filepath"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

func TestCallsiteSplitLiteralAndUnknown(t *testing.T) {
	ev := scanFixture(t, "callsite-crypto")
	if len(ev) == 0 {
		t.Fatal("expected call-site evidence")
	}

	assertParam(t, ev, "python/split_rsa.py", "RSA", "RSA-3072")
	assertUnknown(t, ev, "python/unknown_hash.py")

	assertParam(t, ev, "java/SplitCipher.java", "AES-CBC", "AES/CBC")
	assertUnknown(t, ev, "java/UnknownCipher.java")

	assertParam(t, ev, "js/split_hash.ts", "SHA-384", "SHA-384")
	assertParam(t, ev, "js/split_hash.ts", "RSA", "RSA-4096")
	assertUnknown(t, ev, "js/unknown_jwt.ts")

	assertParam(t, ev, "go/split_rsa.go", "RSA", "RSA-3072")
	assertNamedWithoutInventedSize(t, ev, "go/unknown_rsa.go", "RSA")

	assertParam(t, ev, "csharp/SplitRsa.cs", "RSA", "RSA-3072")
	assertUnknown(t, ev, "csharp/UnknownHash.cs")

	r := nistpqc.New()
	for _, e := range ev {
		if e.RawSignals["algorithm"] != "not-visible" {
			continue
		}
		v := r.Evaluate(e.ToFact())
		if v.Readiness != rules.VerdictUnknown {
			t.Fatalf("unclassified row %s => %s, want unknown", e.CryptoName, v.Readiness)
		}
		if e.Primitive != "unknown" {
			t.Fatalf("unclassified primitive=%s", e.Primitive)
		}
	}
}

func TestExistingFixturesRecordLiteralParameters(t *testing.T) {
	py := scanFixture(t, "python-rsa")
	assertParam(t, py, "src/keys.py", "RSA", "RSA-2048")
	assertParam(t, py, "src/sign.py", "ECDSA", "P-256")

	java := scanFixture(t, "java-tls")
	assertParam(t, java, "TlsHelper.java", "AES-GCM", "AES/GCM")
	assertParam(t, java, "TlsHelper.java", "RSA", "RSA-2048")

	ts := scanFixture(t, "ts-jwt")
	if hasCrypto(ts, "dummy-key") {
		t.Fatal("signer.sign key material must not be read as an algorithm")
	}
	assertParam(t, ts, "src/auth.ts", "RS256", "RSA")

	goev := scanFixture(t, "go-crypto")
	assertParam(t, goev, "rsa_sign.go", "RSA", "RSA-2048")
	assertParam(t, goev, "ecdsa_sign.go", "ECDSA", "P-256")

	cs := scanFixture(t, "csharp-crypto")
	assertParam(t, cs, "RsaSign.cs", "RSA", "RSA-2048")
	assertParam(t, cs, "EcdsaSign.cs", "ECDSA", "P-256")
}

func assertParam(t *testing.T, ev []discovery.Evidence, pathSub, name, param string) {
	t.Helper()
	for _, e := range ev {
		if filepath.Base(e.Location.Path) == filepath.Base(pathSub) || containsPath(e.Location.Path, pathSub) {
			if e.CryptoName == name && e.ParamSet == param {
				return
			}
		}
	}
	t.Fatalf("missing %s %s in %s; got %s", name, param, pathSub, summarize(ev))
}

func assertNamedWithoutInventedSize(t *testing.T, ev []discovery.Evidence, pathSub, name string) {
	t.Helper()
	for _, e := range ev {
		if !containsPath(e.Location.Path, pathSub) || e.CryptoName != name {
			continue
		}
		if e.ParamSet == "RSA-3072" || e.ParamSet == "RSA-2048" || e.ParamSet == "RSA-4096" {
			t.Fatalf("%s invented key size %s", pathSub, e.ParamSet)
		}
		return
	}
	t.Fatalf("missing %s row in %s; got %s", name, pathSub, summarize(ev))
}

func assertUnknown(t *testing.T, ev []discovery.Evidence, pathSub string) {
	t.Helper()
	for _, e := range ev {
		if containsPath(e.Location.Path, pathSub) && e.RawSignals["algorithm"] == "not-visible" {
			return
		}
	}
	t.Fatalf("missing unclassified row in %s; got %s", pathSub, summarize(ev))
}

func containsPath(path, sub string) bool {
	return filepath.ToSlash(path) == sub || filepath.Base(path) == filepath.Base(sub) ||
		(len(path) >= len(sub) && filepath.ToSlash(path)[len(filepath.ToSlash(path))-len(sub):] == sub)
}

func summarize(ev []discovery.Evidence) string {
	out := ""
	for _, e := range ev {
		out += e.Location.Path + " " + e.CryptoName + "/" + e.ParamSet + "; "
	}
	return out
}
