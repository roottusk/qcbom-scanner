package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

func runScan(args []string) error {
	pathArg, outDir, err := parsePathAndOut(args)
	if err != nil {
		return fmt.Errorf("usage: qcbom scan <path> [--out <dir>]: %w", err)
	}

	target, err := filepath.Abs(pathArg)
	if err != nil {
		return err
	}
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("path %q: %w", target, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path %q is not a directory", target)
	}

	started := time.Now().UTC()
	rules := nistpqc.New()

	// Scaffold: discovery returns stub evidence; rules turn facts into verdicts.
	evidence, err := discovery.StubScan(target)
	if err != nil {
		return err
	}

	findings := make([]report.Finding, 0, len(evidence))
	for _, ev := range evidence {
		verdict := rules.Evaluate(ev.ToFact())
		findings = append(findings, report.FindingFromEvidence(ev, verdict, rules.ID()))
	}

	rep := report.Report{
		SchemaVersion:  report.SchemaVersion,
		ScannerVersion: version,
		Mode:           "cli",
		TargetPath:     target,
		StartedAt:      started,
		FinishedAt:     time.Now().UTC(),
		RulesetID:      rules.ID(),
		RulesetVersion: rules.Version(),
		Surfaces:       []string{"source", "lockfile", "image", "binary"},
		Findings:       findings,
		Notes: []string{
			"This is a scaffold stub report. Detectors do not yet parse real crypto APIs.",
			"compliance_tags are empty in MVP; CNSA packs arrive in an enterprise phase.",
		},
	}

	doc := cbom.Placeholder(target, version, findings)

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	reportPath := filepath.Join(outDir, "report.json")
	cbomPath := filepath.Join(outDir, "cbom.json")

	if err := report.WriteJSON(reportPath, rep); err != nil {
		return err
	}
	if err := cbom.WriteJSON(cbomPath, doc); err != nil {
		return err
	}

	fmt.Printf("scan complete (stub)\n")
	fmt.Printf("  target:   %s\n", target)
	fmt.Printf("  ruleset:  %s@%s\n", rules.ID(), rules.Version())
	fmt.Printf("  findings: %d\n", len(findings))
	fmt.Printf("  report:   %s\n", reportPath)
	fmt.Printf("  cbom:     %s\n", cbomPath)
	return nil
}
