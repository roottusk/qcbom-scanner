package cbom_test

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures")
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func findingsFromFixture(t *testing.T, name string) []report.Finding {
	t.Helper()
	root := filepath.Join(fixturesRoot(t), name)
	ev, err := discovery.Run(root, detect.All())
	if err != nil {
		t.Fatalf("scan %s: %v", name, err)
	}
	ruleset := nistpqc.New()
	out := make([]report.Finding, 0, len(ev))
	for _, e := range ev {
		out = append(out, report.FindingFromEvidence(e, ruleset.Evaluate(e.ToFact()), ruleset.ID()))
	}
	return out
}

func componentByName(doc cbom.Document, name string) (cbom.Component, bool) {
	for _, c := range doc.Components {
		if c.Name == name {
			return c, true
		}
	}
	return cbom.Component{}, false
}

func TestPythonRSAFixtureRegistryRefs(t *testing.T) {
	findings := findingsFromFixture(t, "python-rsa")
	doc := cbom.Placeholder("python-rsa", "test", findings)

	wantFamily := map[string]string{
		"RSA":   "RSASSA-PKCS1",
		"ECDSA": "ECDSA",
	}
	for name, family := range wantFamily {
		comp, ok := componentByName(doc, name)
		if !ok {
			t.Fatalf("missing cryptographic-asset component for %q", name)
		}
		if comp.Type != "cryptographic-asset" {
			t.Fatalf("%s type=%q", name, comp.Type)
		}
		if comp.CryptoProperties == nil || comp.CryptoProperties.AlgorithmProperties == nil {
			t.Fatalf("%s missing cryptoProperties.algorithmProperties", name)
		}
		gotFamily := comp.CryptoProperties.AlgorithmProperties.AlgorithmFamily
		if gotFamily != family {
			t.Fatalf("%s algorithmFamily=%q want %q", name, gotFamily, family)
		}
		if len(comp.ExternalReferences) == 0 {
			t.Fatalf("%s missing externalReferences registry link", name)
		}
		ref := comp.ExternalReferences[0]
		if ref.Type != "documentation" {
			t.Fatalf("%s externalReferences.type=%q", name, ref.Type)
		}
		if ref.URL != "https://cyclonedx.org/registry/cryptography/" {
			t.Fatalf("%s externalReferences.url=%q", name, ref.URL)
		}
		if ref.Comment == "" {
			t.Fatalf("%s externalReferences.comment empty", name)
		}
	}
}

func TestUnmappedKeepsLocalName(t *testing.T) {
	findings := []report.Finding{{
		FindingID:        "fnd_lib",
		Crypto:           report.Crypto{Name: "BouncyCastle", Primitive: "other"},
		CBOMComponentRef: "component-lib",
	}}
	doc := cbom.Placeholder("mixed", "test", findings)
	comp, ok := componentByName(doc, "BouncyCastle")
	if !ok {
		t.Fatal("expected local name preserved as component name")
	}
	if len(comp.ExternalReferences) != 0 {
		t.Fatalf("unmapped should omit registry refs, got %#v", comp.ExternalReferences)
	}
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		if comp.CryptoProperties.AlgorithmProperties.AlgorithmFamily != "" {
			t.Fatalf("unmapped must not invent algorithmFamily")
		}
	}
}
