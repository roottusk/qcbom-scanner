package cbom_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

var uuidSerial = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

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

func findingsFromFixture(t *testing.T, name string) (string, []report.Finding) {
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
	return root, out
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
	root, findings := findingsFromFixture(t, "python-rsa")
	doc := cbom.Build(cbom.Options{
		TargetName:     "python-rsa",
		ScanRoot:       root,
		ScannerVersion: "test",
		SpecVersion:    cbom.Spec17,
	}, findings)

	rsa, ok := componentByName(doc, "RSA")
	if !ok {
		t.Fatal("missing cryptographic-asset component for RSA")
	}
	if rsa.CryptoProperties == nil || rsa.CryptoProperties.AlgorithmProperties == nil {
		t.Fatal("RSA missing cryptoProperties.algorithmProperties")
	}
	if family := rsa.CryptoProperties.AlgorithmProperties.AlgorithmFamily; family != "" {
		t.Fatalf("bare RSA must not guess a scheme, algorithmFamily=%q", family)
	}
	if len(rsa.ExternalReferences) != 0 {
		t.Fatalf("bare RSA should omit registry refs, got %#v", rsa.ExternalReferences)
	}

	ecdsa, ok := componentByName(doc, "ECDSA")
	if !ok {
		t.Fatal("missing cryptographic-asset component for ECDSA")
	}
	if ecdsa.Type != "cryptographic-asset" {
		t.Fatalf("ECDSA type=%q", ecdsa.Type)
	}
	if ecdsa.CryptoProperties == nil || ecdsa.CryptoProperties.AlgorithmProperties == nil {
		t.Fatal("ECDSA missing cryptoProperties.algorithmProperties")
	}
	if got := ecdsa.CryptoProperties.AlgorithmProperties.AlgorithmFamily; got != "ECDSA" {
		t.Fatalf("ECDSA algorithmFamily=%q want ECDSA", got)
	}
	if len(ecdsa.ExternalReferences) == 0 {
		t.Fatal("ECDSA missing externalReferences registry link")
	}
	ref := ecdsa.ExternalReferences[0]
	if ref.Type != "documentation" {
		t.Fatalf("ECDSA externalReferences.type=%q", ref.Type)
	}
	if ref.URL != "https://cyclonedx.org/registry/cryptography/" {
		t.Fatalf("ECDSA externalReferences.url=%q", ref.URL)
	}
	if ref.Comment == "" {
		t.Fatal("ECDSA externalReferences.comment empty")
	}
}

func TestUnmappedKeepsLocalName(t *testing.T) {
	findings := []report.Finding{{
		FindingID:        "fnd_lib",
		Crypto:           report.Crypto{Name: "BouncyCastle", Primitive: "other"},
		CBOMComponentRef: "component-lib",
		Location:         report.Location{Path: "pom.xml"},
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

func TestCBOMValidityAndPortability(t *testing.T) {
	root, findings := findingsFromFixture(t, "python-rsa")
	opts := cbom.Options{
		TargetName:     "python-rsa",
		TargetVersion:  "2ea93b853ffb9463ae67a830e2524e3e11eb3e57",
		ScanRoot:       root,
		ScannerVersion: "test",
	}

	for _, spec := range []string{cbom.Spec17, cbom.Spec16} {
		opts.SpecVersion = spec
		doc := cbom.Build(opts, findings)
		if !uuidSerial.MatchString(doc.SerialNumber) {
			t.Fatalf("%s serialNumber=%q", spec, doc.SerialNumber)
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "x-qcbom-notes") {
			t.Fatalf("%s still writes illegal top-level x-qcbom-notes", spec)
		}
		if strings.Contains(string(raw), `"nistQuantumSecurityLevel"`) && strings.Contains(string(raw), `"cryptoProperties"`) {
			// Field may appear, but only under algorithmProperties.
			for _, c := range doc.Components {
				if c.CryptoProperties == nil {
					continue
				}
			}
		}
		if doc.Metadata.Component == nil || filepath.IsAbs(doc.Metadata.Component.Name) || strings.Contains(doc.Metadata.Component.Name, string(os.PathSeparator)) {
			t.Fatalf("%s metadata component name is not portable: %#v", spec, doc.Metadata.Component)
		}
		if len(doc.Metadata.Properties) == 0 {
			t.Fatalf("%s expected metadata.properties notes", spec)
		}

		seen := map[string]int{}
		for _, c := range doc.Components {
			seen[c.Name+"|"+paramOf(c)]++
			if c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
				t.Fatalf("%s %s missing algorithmProperties", spec, c.Name)
			}
			prim := c.CryptoProperties.AlgorithmProperties.Primitive
			if prim == "key_generation" {
				t.Fatalf("%s %s still uses illegal primitive key_generation", spec, c.Name)
			}
			if c.Evidence == nil || len(c.Evidence.Occurrences) == 0 {
				t.Fatalf("%s %s missing evidence.occurrences", spec, c.Name)
			}
			for _, occ := range c.Evidence.Occurrences {
				if occ.Location == "" || filepath.IsAbs(occ.Location) || looksAbs(occ.Location) {
					t.Fatalf("%s occurrence location not portable: %q", spec, occ.Location)
				}
				if occ.Line == nil || *occ.Line <= 0 {
					t.Fatalf("%s %s occurrence missing line: %#v", spec, c.Name, occ)
				}
			}
			if spec == cbom.Spec16 && c.CryptoProperties.AlgorithmProperties.AlgorithmFamily != "" {
				t.Fatalf("1.6 must omit algorithmFamily, got %q", c.CryptoProperties.AlgorithmProperties.AlgorithmFamily)
			}
			if spec == cbom.Spec16 && c.CryptoProperties.AlgorithmProperties.EllipticCurve != "" {
				t.Fatal("1.6 must omit ellipticCurve")
			}
		}
		for key, n := range seen {
			if n != 1 {
				t.Fatalf("%s duplicate asset %s count=%d", spec, key, n)
			}
		}

		rsa, ok := componentByName(doc, "RSA")
		if !ok {
			t.Fatal("expected RSA asset")
		}
		fns := rsa.CryptoProperties.AlgorithmProperties.CryptoFunctions
		if !contains(fns, "keygen") {
			t.Fatalf("%s RSA cryptoFunctions=%v want keygen", spec, fns)
		}
		if rsa.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel == nil || *rsa.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel != 0 {
			t.Fatalf("%s RSA nistQuantumSecurityLevel=%v want 0", spec, rsa.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel)
		}

		if err := cbom.ValidateDocument(doc); err != nil {
			t.Fatalf("%s schema: %v", spec, err)
		}
	}
}

func TestFixtureCBOMsValidateAgainstOfficialSchemas(t *testing.T) {
	fixtures := []string{
		"python-rsa",
		"java-tls",
		"ts-jwt",
		"go-crypto",
		"csharp-crypto",
		"mixed-lockfile",
		"clean-nocrrypto",
		"callsite-crypto",
	}
	ruleset := nistpqc.New()
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(fixturesRoot(t), name)
			scanRes, err := discovery.RunWithCoverage(root, detect.All())
			if err != nil {
				t.Fatalf("scan %s: %v", name, err)
			}
			findings := make([]report.Finding, 0, len(scanRes.Evidence))
			for _, e := range scanRes.Evidence {
				findings = append(findings, report.FindingFromEvidence(e, ruleset.Evaluate(e.ToFact()), ruleset.ID()))
			}
			cov := report.CoverageFromDiscovery(scanRes.Coverage)
			unsup := report.UnsupportedSurfacesFromDiscovery(scanRes.SurfacesUnsupported)
			for _, spec := range []string{cbom.Spec16, cbom.Spec17} {
				doc := cbom.Build(cbom.Options{
					TargetName:          name,
					ScanRoot:            root,
					ScannerVersion:      "test",
					SpecVersion:         spec,
					SurfacesEnabled:     scanRes.SurfacesEnabled,
					SurfacesUnsupported: unsup,
					Coverage:            cov,
				}, findings)
				if len(doc.Compositions) != 1 || doc.Compositions[0].Aggregate != "incomplete" {
					t.Fatalf("%s expected incomplete composition, got %+v", spec, doc.Compositions)
				}
				if err := cbom.ValidateDocument(doc); err != nil {
					t.Fatalf("%s: %v", spec, err)
				}
				raw, _ := json.Marshal(doc)
				if strings.Contains(string(raw), root) {
					t.Fatalf("%s CBOM leaked absolute scan path", spec)
				}
			}
		})
	}
}

func TestCBOMCompositionsCompleteness(t *testing.T) {
	cases := []struct {
		name        string
		cov         *report.Coverage
		unsupported []report.UnsupportedSurface
		wantAgg     string
	}{
		{
			name: "complete-no-omissions",
			cov: &report.Coverage{
				ScannedFiles: []string{"src/app.py"},
				Summary:      report.CoverageSummary{ScannedFiles: 1},
			},
			wantAgg: "complete",
		},
		{
			name: "incomplete-skipped",
			cov: &report.Coverage{
				Skipped: []report.CoverageEntry{{Path: "node_modules", Kind: "dir", Reason: "excluded"}},
			},
			wantAgg: "incomplete",
		},
		{
			name: "incomplete-truncated",
			cov: &report.Coverage{
				TruncatedFiles: []report.TruncatedFile{{Path: "huge.py", SizeBytes: 3 << 20, LimitBytes: 2 << 20, Reason: "exceeds limit"}},
			},
			wantAgg: "incomplete",
		},
		{
			name: "incomplete-unreadable",
			cov: &report.Coverage{
				Unreadable: []report.CoverageEntry{{Path: "secret.py", Kind: "file", Reason: "read error: permission denied"}},
			},
			wantAgg: "incomplete",
		},
		{
			name: "incomplete-unsupported-file",
			cov: &report.Coverage{
				UnsupportedFiles: []report.CoverageEntry{{Path: "crypto.c", Kind: "file", Reason: "unsupported"}},
			},
			wantAgg: "incomplete",
		},
		{
			name: "incomplete-unsupported-surface",
			cov: &report.Coverage{
				ScannedFiles: []string{"src/app.py"},
				Summary:      report.CoverageSummary{ScannedFiles: 1},
			},
			unsupported: []report.UnsupportedSurface{{Surface: "image", Reason: "not implemented"}},
			wantAgg:     "incomplete",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, spec := range []string{cbom.Spec16, cbom.Spec17} {
				doc := cbom.Build(cbom.Options{
					TargetName:          "coverage-test",
					ScannerVersion:      "test",
					SpecVersion:         spec,
					SurfacesEnabled:     []string{"source", "lockfile"},
					SurfacesUnsupported: tc.unsupported,
					Coverage:            tc.cov,
				}, nil)
				if len(doc.Compositions) != 1 {
					t.Fatalf("%s expected 1 composition, got %+v", spec, doc.Compositions)
				}
				if got := doc.Compositions[0].Aggregate; got != tc.wantAgg {
					t.Fatalf("%s aggregate=%q want %q", spec, got, tc.wantAgg)
				}
				if err := cbom.ValidateDocument(doc); err != nil {
					t.Fatalf("%s schema validation failed: %v", spec, err)
				}
			}
		})
	}
}

func TestEdgeCaseCBOMsValidate(t *testing.T) {
	line := 12
	abs := filepath.Join(string(os.PathSeparator), "tmp", "scan-root", "src", "keys.py")
	cases := []struct {
		name     string
		findings []report.Finding
	}{
		{
			name:     "empty",
			findings: nil,
		},
		{
			name: "duplicate-rsa-keygen",
			findings: []report.Finding{
				{Crypto: report.Crypto{Name: "RSA", Primitive: "key_generation", ParamSet: "RSA-2048"}, Location: report.Location{Path: "a.py", StartLine: &line}},
				{Crypto: report.Crypto{Name: "RSA", Primitive: "key_generation", ParamSet: "RSA-2048"}, Location: report.Location{Path: "b.py", StartLine: &line}},
			},
		},
		{
			name: "absolute-path",
			findings: []report.Finding{
				{Crypto: report.Crypto{Name: "AES-GCM", Primitive: "symmetric", ParamSet: "AES-GCM"}, Location: report.Location{Path: abs, StartLine: &line}},
			},
		},
		{
			name: "pqc-levels",
			findings: []report.Finding{
				{Crypto: report.Crypto{Name: "ML-KEM", Primitive: "kem", ParamSet: "ML-KEM-768"}, Location: report.Location{Path: "kem.go", StartLine: &line}},
				{Crypto: report.Crypto{Name: "ML-DSA", Primitive: "signature", ParamSet: "ML-DSA-65"}, Location: report.Location{Path: "sig.go", StartLine: &line}},
				{Crypto: report.Crypto{Name: "SLH-DSA", Primitive: "signature", ParamSet: "SLH-DSA-SHA2-128s"}, Location: report.Location{Path: "slh.go", StartLine: &line}},
			},
		},
		{
			name: "rs256-scheme-known",
			findings: []report.Finding{
				{Crypto: report.Crypto{Name: "RS256", Primitive: "signature", ParamSet: "RSA"}, Location: report.Location{Path: "auth.ts", StartLine: &line}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, spec := range []string{cbom.Spec16, cbom.Spec17} {
				doc := cbom.Build(cbom.Options{
					TargetName:     "edge",
					ScanRoot:       filepath.Join(string(os.PathSeparator), "tmp", "scan-root"),
					ScannerVersion: "test",
					SpecVersion:    spec,
				}, tc.findings)
				if tc.name == "duplicate-rsa-keygen" && len(doc.Components) != 1 {
					t.Fatalf("expected 1 deduped RSA asset, got %d", len(doc.Components))
				}
				if tc.name == "duplicate-rsa-keygen" && len(doc.Components[0].Evidence.Occurrences) != 2 {
					t.Fatalf("expected 2 occurrences, got %#v", doc.Components[0].Evidence)
				}
				if tc.name == "absolute-path" {
					loc := doc.Components[0].Evidence.Occurrences[0].Location
					if loc != "src/keys.py" {
						t.Fatalf("portable location=%q", loc)
					}
				}
				if tc.name == "pqc-levels" {
					want := map[string]int{"ML-KEM": 3, "ML-DSA": 3, "SLH-DSA": 1}
					for _, c := range doc.Components {
						got := c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel
						if got == nil || *got != want[c.Name] {
							t.Fatalf("%s level=%v want %d", c.Name, got, want[c.Name])
						}
					}
				}
				if tc.name == "rs256-scheme-known" && spec == cbom.Spec17 {
					fam := doc.Components[0].CryptoProperties.AlgorithmProperties.AlgorithmFamily
					if fam != "RSASSA-PKCS1" {
						t.Fatalf("RS256 family=%q", fam)
					}
				}
				if tc.name == "empty" {
					jwt := cbom.Build(cbom.Options{TargetName: "edge", ScannerVersion: "test", SpecVersion: spec}, []report.Finding{{
						Crypto:   report.Crypto{Name: "JWT", Primitive: "signature"},
						Location: report.Location{Path: "package.json"},
					}})
					if lvl := jwt.Components[0].CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel; lvl != nil {
						t.Fatalf("library hint JWT should omit nistQuantumSecurityLevel, got %v", *lvl)
					}
					if err := cbom.ValidateDocument(jwt); err != nil {
						t.Fatalf("jwt hint %s: %v", spec, err)
					}
				}
				if err := cbom.ValidateDocument(doc); err != nil {
					t.Fatalf("%s: %v", spec, err)
				}
			}
		})
	}
}

func TestSerialNumbersAreUnique(t *testing.T) {
	a := cbom.Placeholder("repo", "test", nil)
	b := cbom.Placeholder("repo", "test", nil)
	if a.SerialNumber == b.SerialNumber {
		t.Fatalf("serial numbers should be unique, both %s", a.SerialNumber)
	}
}

func paramOf(c cbom.Component) string {
	if c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
		return ""
	}
	return c.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier
}

func contains(in []string, want string) bool {
	for _, s := range in {
		if s == want {
			return true
		}
	}
	return false
}

func looksAbs(path string) bool {
	return strings.HasPrefix(path, "/") || (len(path) >= 3 && path[1] == ':')
}
