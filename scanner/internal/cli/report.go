package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	"github.com/roottusk/qcbom-scanner/scanner/internal/scanrun"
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
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("path %q: %w", target, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path %q is not a directory", target)
	}

	result, err := scanrun.Write(scanrun.Options{
		TargetPath:     target,
		OutDir:         outDir,
		ScannerVersion: Version,
		Notes: []string{
			"report subcommand: same discovery + nist_pqc pipeline as scan.",
			"Active surfaces: source and lockfile. Image and binary surfaces are unsupported stubs.",
		},
	})
	if err != nil {
		return err
	}

	printFindingsSummary(result.Report)
	fmt.Printf("\nwrote %s\nwrote %s\nwrote %s\nwrote %s\n", result.ReportPath, result.FindingsPath, result.CBOMPath, result.CBOM16Path)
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
	printCoverageSummary(rep)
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
