// Package scanrun runs discovery + nist_pqc classification and writes
// report.json, findings.json, and cbom.json for one local tree.
//
// CLI scan/report and GitHub ingest share this path so org inventory uses
// the same facts, verdicts, and output files as a single-path scan.
package scanrun

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

// Options configure one local scan write.
type Options struct {
	TargetPath     string
	OutDir         string
	ScannerVersion string
	// RepoLabel overrides finding.Repo (e.g. "owner/name" for GitHub ingest).
	// Empty keeps detector defaults (usually the directory basename).
	RepoLabel string
	Notes     []string
}

// Result is the written inventory for one tree.
type Result struct {
	Report       report.Report
	Findings     []report.Finding
	ReportPath   string
	FindingsPath string
	CBOMPath     string
}

// DefaultNotes are the local-scan notes used by `qcbom scan`.
func DefaultNotes() []string {
	return []string{
		"Crypto discovery MVP: Python, Java, TS/JS, Go, C# source + lockfile hints.",
		"Image/binary detectors are stubs (empty).",
		"compliance_tags are empty in MVP; CNSA packs arrive in an enterprise phase.",
	}
}

// Write scans TargetPath and writes report/findings/CBOM under OutDir.
func Write(opts Options) (Result, error) {
	target, err := filepath.Abs(opts.TargetPath)
	if err != nil {
		return Result{}, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return Result{}, err
	}
	if !info.IsDir() {
		return Result{}, errNotDir(target)
	}

	started := time.Now().UTC()
	rules := nistpqc.New()

	evidence, err := discovery.Run(target, detect.All())
	if err != nil {
		return Result{}, err
	}
	if opts.RepoLabel != "" {
		for i := range evidence {
			evidence[i].Repo = opts.RepoLabel
		}
	}

	findings := make([]report.Finding, 0, len(evidence))
	for _, ev := range evidence {
		verdict := rules.Evaluate(ev.ToFact())
		findings = append(findings, report.FindingFromEvidence(ev, verdict, rules.ID()))
	}

	notes := opts.Notes
	if len(notes) == 0 {
		notes = DefaultNotes()
	}

	rep := report.Report{
		SchemaVersion:  report.SchemaVersion,
		ScannerVersion: opts.ScannerVersion,
		Mode:           "cli",
		TargetPath:     target,
		StartedAt:      started,
		FinishedAt:     time.Now().UTC(),
		RulesetID:      rules.ID(),
		RulesetVersion: rules.Version(),
		Surfaces:       []string{"source", "lockfile", "image", "binary"},
		Findings:       findings,
		Notes:          notes,
	}

	doc := cbom.Placeholder(target, opts.ScannerVersion, findings)

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return Result{}, err
	}
	reportPath := filepath.Join(opts.OutDir, "report.json")
	findingsPath := filepath.Join(opts.OutDir, "findings.json")
	cbomPath := filepath.Join(opts.OutDir, "cbom.json")

	if err := report.WriteJSON(reportPath, rep); err != nil {
		return Result{}, err
	}
	if err := writeFindingsJSON(findingsPath, findings); err != nil {
		return Result{}, err
	}
	if err := cbom.WriteJSON(cbomPath, doc); err != nil {
		return Result{}, err
	}

	return Result{
		Report:       rep,
		Findings:     findings,
		ReportPath:   reportPath,
		FindingsPath: findingsPath,
		CBOMPath:     cbomPath,
	}, nil
}

func writeFindingsJSON(path string, findings []report.Finding) error {
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

type dirError string

func (e dirError) Error() string { return "path " + string(e) + " is not a directory" }

func errNotDir(target string) error { return dirError(target) }
