package report

import (
	"encoding/json"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
)

func TestFindingJSONShape(t *testing.T) {
	line := 42
	ev := discovery.Evidence{
		ID:         "stub_1",
		Repo:       "demo",
		Surface:    discovery.SurfaceSource,
		Location:   discovery.Location{Path: "a.ts", StartLine: &line},
		CryptoName: "RS256",
		Primitive:  "signature",
		ParamSet:   "RSA-2048",
	}
	v := rules.Verdict{
		Readiness:      rules.VerdictNotPQCReady,
		Title:          "RSA not PQC-ready",
		Rationale:      "classical public-key",
		ComplianceTags: []string{},
	}
	f := FindingFromEvidence(ev, v, "nist_pqc")
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"finding_id", "repo", "location", "readiness_verdict", "rationale", "compliance_tags"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing key %s in %s", key, raw)
		}
	}
}
