// Package report defines the CLI/UI findings JSON schema.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
)

// SchemaVersion documents the report JSON shape for consumers (UI, CI).
const SchemaVersion = "0.1.0"

// Report is the top-level local scan output.
type Report struct {
	SchemaVersion  string    `json:"schema_version"`
	ScannerVersion string    `json:"scanner_version"`
	Mode           string    `json:"mode"` // cli | saas
	TargetPath     string    `json:"target_path"`
	StartedAt      time.Time `json:"started_at"`
	FinishedAt     time.Time `json:"finished_at"`
	RulesetID      string    `json:"ruleset_id"`
	RulesetVersion string    `json:"ruleset_version"`
	Surfaces       []string  `json:"surfaces_enabled"`
	Findings       []Finding `json:"findings"`
	Notes          []string  `json:"notes,omitempty"`
}

// Location mirrors discovery location for JSON stability.
type Location struct {
	Path      string `json:"path"`
	StartLine *int   `json:"start_line,omitempty"`
	EndLine   *int   `json:"end_line,omitempty"`
}

// Crypto describes the asset named in a finding.
type Crypto struct {
	Name      string `json:"name"`
	Primitive string `json:"primitive"`
	ParamSet  string `json:"parameter_set,omitempty"`
}

// Finding is the UI line-item shape: repo, file, line, verdict, rationale.
type Finding struct {
	FindingID        string   `json:"finding_id"`
	Repo             string   `json:"repo"`
	Surface          string   `json:"surface"`
	Location         Location `json:"location"`
	Crypto           Crypto   `json:"crypto"`
	ReadinessVerdict string   `json:"readiness_verdict"`
	Ruleset          string   `json:"ruleset"`
	ComplianceTags   []string `json:"compliance_tags"`
	Title            string   `json:"title"`
	Rationale        string   `json:"rationale"`
	Status           string   `json:"status"`
	CBOMComponentRef string   `json:"cbom_component_ref,omitempty"`
}

// FindingFromEvidence joins a discovery fact with a rules verdict.
func FindingFromEvidence(ev discovery.Evidence, v rules.Verdict, rulesetID string) Finding {
	tags := v.ComplianceTags
	if tags == nil {
		tags = []string{}
	}
	return Finding{
		FindingID: fmt.Sprintf("fnd_%s", ev.ID),
		Repo:      ev.Repo,
		Surface:   string(ev.Surface),
		Location: Location{
			Path:      ev.Location.Path,
			StartLine: ev.Location.StartLine,
			EndLine:   ev.Location.EndLine,
		},
		Crypto: Crypto{
			Name:      ev.CryptoName,
			Primitive: ev.Primitive,
			ParamSet:  ev.ParamSet,
		},
		ReadinessVerdict: string(v.Readiness),
		Ruleset:          rulesetID,
		ComplianceTags:   tags,
		Title:            v.Title,
		Rationale:        v.Rationale,
		Status:           "open",
		CBOMComponentRef: "component-" + ev.ID,
	}
}

// WriteJSON writes a pretty-printed report.
func WriteJSON(path string, rep Report) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}
