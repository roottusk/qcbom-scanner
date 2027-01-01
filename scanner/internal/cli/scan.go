package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	"github.com/roottusk/qcbom-scanner/scanner/internal/scanrun"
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

	result, err := scanrun.Write(scanrun.Options{
		TargetPath:     target,
		OutDir:         outDir,
		ScannerVersion: Version,
	})
	if err != nil {
		return err
	}

	fmt.Printf("scan complete\n")
	fmt.Printf("  target:   %s\n", target)
	fmt.Printf("  ruleset:  %s@%s\n", result.Report.RulesetID, result.Report.RulesetVersion)
	fmt.Printf("  findings: %d\n", len(result.Findings))
	fmt.Printf("  report:   %s\n", result.ReportPath)
	fmt.Printf("  findings: %s\n", result.FindingsPath)
	fmt.Printf("  cbom:     %s\n", result.CBOMPath)
	fmt.Printf("  cbom 1.6: %s\n", result.CBOM16Path)
	return nil
}

func writeFindingsJSON(path string, findings []report.Finding) error {
	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}
