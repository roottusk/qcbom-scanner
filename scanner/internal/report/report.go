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
	SchemaVersion       string               `json:"schema_version"`
	ScannerVersion      string               `json:"scanner_version"`
	Mode                string               `json:"mode"` // cli | saas
	TargetPath          string               `json:"target_path"`
	StartedAt           time.Time            `json:"started_at"`
	FinishedAt          time.Time            `json:"finished_at"`
	RulesetID           string               `json:"ruleset_id"`
	RulesetVersion      string               `json:"ruleset_version"`
	Surfaces            []string             `json:"surfaces_enabled"`
	UnsupportedSurfaces []UnsupportedSurface `json:"surfaces_unsupported,omitempty"`
	Coverage            *Coverage            `json:"coverage,omitempty"`
	Findings            []Finding            `json:"findings"`
	Notes               []string             `json:"notes,omitempty"`
}

// UnsupportedSurface names a planned scan surface that did not run.
type UnsupportedSurface struct {
	Surface string `json:"surface"`
	Reason  string `json:"reason"`
}

// Coverage records explicit repo-relative scan coverage for report.json.
type Coverage struct {
	MaxFileBytes     int64           `json:"max_file_bytes"`
	Completeness     string          `json:"completeness"`
	Summary          CoverageSummary `json:"summary"`
	ScannedFiles     []string        `json:"scanned_files"`
	Skipped          []CoverageEntry `json:"skipped"`
	TruncatedFiles   []TruncatedFile `json:"truncated_files"`
	Unreadable       []CoverageEntry `json:"unreadable"`
	UnsupportedFiles []CoverageEntry `json:"unsupported_files"`
}

// CoverageSummary holds counts across each scan coverage bucket.
type CoverageSummary struct {
	ScannedFiles     int `json:"scanned_files"`
	Skipped          int `json:"skipped"`
	TruncatedFiles   int `json:"truncated_files"`
	Unreadable       int `json:"unreadable"`
	UnsupportedFiles int `json:"unsupported_files"`
}

// CoverageEntry records one skipped, unreadable, or unsupported repo-relative path.
type CoverageEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Reason string `json:"reason"`
}

// TruncatedFile records a scanned file capped at the per-file size limit.
type TruncatedFile struct {
	Path       string `json:"path"`
	SizeBytes  int64  `json:"size_bytes"`
	LimitBytes int64  `json:"limit_bytes"`
	Reason     string `json:"reason"`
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

// UnsupportedSurfacesFromDiscovery maps discovery unsupported surfaces to report JSON.
func UnsupportedSurfacesFromDiscovery(in []discovery.UnsupportedSurface) []UnsupportedSurface {
	if len(in) == 0 {
		return nil
	}
	out := make([]UnsupportedSurface, len(in))
	for i, s := range in {
		out[i] = UnsupportedSurface{Surface: s.Surface, Reason: s.Reason}
	}
	return out
}

// CoverageFromDiscovery maps discovery coverage into the report JSON shape.
func CoverageFromDiscovery(dc discovery.Coverage) *Coverage {
	scanned := make([]string, len(dc.ScannedFiles))
	copy(scanned, dc.ScannedFiles)

	skipped := make([]CoverageEntry, len(dc.Skipped))
	for i, e := range dc.Skipped {
		skipped[i] = CoverageEntry{Path: e.Path, Kind: e.Kind, Reason: e.Reason}
	}

	truncated := make([]TruncatedFile, len(dc.TruncatedFiles))
	for i, t := range dc.TruncatedFiles {
		truncated[i] = TruncatedFile{
			Path:       t.Path,
			SizeBytes:  t.SizeBytes,
			LimitBytes: t.LimitBytes,
			Reason:     t.Reason,
		}
	}

	unreadable := make([]CoverageEntry, len(dc.Unreadable))
	for i, u := range dc.Unreadable {
		unreadable[i] = CoverageEntry{Path: u.Path, Kind: u.Kind, Reason: u.Reason}
	}

	unsupported := make([]CoverageEntry, len(dc.UnsupportedFiles))
	for i, u := range dc.UnsupportedFiles {
		unsupported[i] = CoverageEntry{Path: u.Path, Kind: u.Kind, Reason: u.Reason}
	}

	return &Coverage{
		MaxFileBytes: dc.MaxFileBytes,
		Completeness: dc.Completeness,
		Summary: CoverageSummary{
			ScannedFiles:     dc.Summary.ScannedFiles,
			Skipped:          dc.Summary.Skipped,
			TruncatedFiles:   dc.Summary.TruncatedFiles,
			Unreadable:       dc.Summary.Unreadable,
			UnsupportedFiles: dc.Summary.UnsupportedFiles,
		},
		ScannedFiles:     scanned,
		Skipped:          skipped,
		TruncatedFiles:   truncated,
		Unreadable:       unreadable,
		UnsupportedFiles: unsupported,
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
