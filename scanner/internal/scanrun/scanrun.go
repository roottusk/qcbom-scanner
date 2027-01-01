// Package scanrun runs discovery + nist_pqc classification and writes
// report.json, findings.json, cbom.json, and cbom-1.6.json for one local tree.
//
// CLI scan/report and GitHub ingest share this path so org inventory uses
// the same facts, verdicts, coverage, and output files as a single-path scan.
package scanrun

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	CBOM16Path   string
}

// DefaultNotes are the local-scan notes used by `qcbom scan`.
func DefaultNotes() []string {
	return []string{
		"Crypto discovery MVP: Python, Java, TS/JS, Go, C# source + lockfile hints.",
		"Active surfaces: source and lockfile. Image and binary surfaces are unsupported stubs.",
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

	scanRes, err := discovery.RunWithCoverage(target, detect.All())
	if err != nil {
		return Result{}, err
	}
	evidence := scanRes.Evidence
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

	unsupportedSurfaces := report.UnsupportedSurfacesFromDiscovery(scanRes.SurfacesUnsupported)
	coverage := report.CoverageFromDiscovery(scanRes.Coverage)

	rep := report.Report{
		SchemaVersion:       report.SchemaVersion,
		ScannerVersion:      opts.ScannerVersion,
		Mode:                "cli",
		TargetPath:          target,
		StartedAt:           started,
		FinishedAt:          time.Now().UTC(),
		RulesetID:           rules.ID(),
		RulesetVersion:      rules.Version(),
		Surfaces:            scanRes.SurfacesEnabled,
		UnsupportedSurfaces: unsupportedSurfaces,
		Coverage:            coverage,
		Findings:            findings,
		Notes:               notes,
	}

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return Result{}, err
	}
	reportPath := filepath.Join(opts.OutDir, "report.json")
	findingsPath := filepath.Join(opts.OutDir, "findings.json")

	if err := report.WriteJSON(reportPath, rep); err != nil {
		return Result{}, err
	}
	if err := writeFindingsJSON(findingsPath, findings); err != nil {
		return Result{}, err
	}
	cbomPath, cbom16Path, err := cbom.WriteFiles(opts.OutDir, cbomOptions(target, opts, rep), findings)
	if err != nil {
		return Result{}, err
	}

	return Result{
		Report:       rep,
		Findings:     findings,
		ReportPath:   reportPath,
		FindingsPath: findingsPath,
		CBOMPath:     cbomPath,
		CBOM16Path:   cbom16Path,
	}, nil
}

func cbomOptions(target string, opts Options, rep report.Report) cbom.Options {
	name := strings.TrimSpace(opts.RepoLabel)
	if name == "" {
		name = filepath.Base(target)
	}
	return cbom.Options{
		TargetName:          name,
		TargetVersion:       gitHEAD(target),
		ScanRoot:            target,
		ScannerVersion:      opts.ScannerVersion,
		SurfacesEnabled:     rep.Surfaces,
		SurfacesUnsupported: rep.UnsupportedSurfaces,
		Coverage:            rep.Coverage,
	}
}

func gitHEAD(target string) string {
	cmd := exec.Command("git", "-C", target, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	sha := strings.TrimSpace(string(out))
	if len(sha) < 7 {
		return ""
	}
	return sha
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
