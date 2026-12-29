package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	nistpqc "github.com/roottusk/qcbom-scanner/scanner/internal/rules/nist_pqc"
)

func runReport(args []string) error {
	fromFile, rest, err := extractFromFlag(args)
	if err != nil {
		return err
	}
	if fromFile != "" {
		return summarizeExisting(fromFile)
	}

	pathArg, outDir, err := parsePathAndOut(rest)
	if err != nil {
		return fmt.Errorf("usage: qcbom report <path> [--out <dir>]  OR  qcbom report --from <report.json>: %w", err)
	}

	target, err := filepath.Abs(pathArg)
	if err != nil {
		return err
	}
	if _, err := os.Stat(target); err != nil {
		return fmt.Errorf("path %q: %w", target, err)
	}

	started := time.Now().UTC()
	rules := nistpqc.New()
	evidence, err := discovery.Run(target, detect.All())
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
		ScannerVersion: Version,
		Mode:           "cli",
		TargetPath:     target,
		StartedAt:      started,
		FinishedAt:     time.Now().UTC(),
		RulesetID:      rules.ID(),
		RulesetVersion: rules.Version(),
		Surfaces:       []string{"source", "lockfile", "image", "binary"},
		Findings:       findings,
		Notes: []string{
			"report subcommand: same discovery + nist_pqc pipeline as scan.",
		},
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	reportPath := filepath.Join(outDir, "report.json")
	findingsPath := filepath.Join(outDir, "findings.json")
	if err := report.WriteJSON(reportPath, rep); err != nil {
		return err
	}
	if err := writeFindingsJSON(findingsPath, findings); err != nil {
		return err
	}
	cbomPath, cbom16Path, err := cbom.WriteFiles(outDir, cbom.Options{
		TargetName:     filepath.Base(target),
		ScanRoot:       target,
		ScannerVersion: Version,
	}, findings)
	if err != nil {
		return err
	}

	printFindingsSummary(rep)
	fmt.Printf("\nwrote %s\nwrote %s\nwrote %s\nwrote %s\n", reportPath, findingsPath, cbomPath, cbom16Path)
	return nil
}

func extractFromFlag(args []string) (from string, rest []string, err error) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--from":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--from requires a report.json path")
			}
			from = args[i+1]
			i++
		case strings.HasPrefix(a, "--from="):
			from = strings.TrimPrefix(a, "--from=")
		default:
			rest = append(rest, a)
		}
	}
	return from, rest, nil
}

func summarizeExisting(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var rep report.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return fmt.Errorf("parse report: %w", err)
	}
	printFindingsSummary(rep)
	return nil
}

func printFindingsSummary(rep report.Report) {
	fmt.Printf("QCBOM crypto inventory (schema %s)\n", rep.SchemaVersion)
	fmt.Printf("  target:   %s\n", rep.TargetPath)
	fmt.Printf("  ruleset:  %s@%s\n", rep.RulesetID, rep.RulesetVersion)
	fmt.Printf("  findings: %d\n\n", len(rep.Findings))
	for _, f := range rep.Findings {
		line := "?"
		if f.Location.StartLine != nil {
			line = fmt.Sprintf("%d", *f.Location.StartLine)
		}
		// Display label only — JSON readiness_verdict enums stay unchanged.
		fmt.Printf("  [%s] %s\n", verdictDisplayLabel(f.ReadinessVerdict), f.Title)
		fmt.Printf("      %s:%s  (%s)\n", f.Location.Path, line, f.Repo)
		fmt.Printf("      %s\n\n", f.Rationale)
	}
}

// verdictDisplayLabel maps stable readiness_verdict enums to inventory-first
// presentation labels for the human CLI summary.
func verdictDisplayLabel(verdict string) string {
	switch verdict {
	case "not_pqc_ready":
		return "migration debt"
	case "pqc_ready":
		return "NIST PQC aligned"
	case "conditionally_ready":
		return "conditional"
	case "informational":
		return "inventory note"
	case "unknown":
		return "unclassified"
	default:
		return verdict
	}
}
