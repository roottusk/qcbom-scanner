package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
	printCoverageSummary(result.Report)
	fmt.Printf("  findings: %d\n", len(result.Findings))
	fmt.Printf("  report:   %s\n", result.ReportPath)
	fmt.Printf("  findings: %s\n", result.FindingsPath)
	fmt.Printf("  cbom:     %s\n", result.CBOMPath)
	fmt.Printf("  cbom 1.6: %s\n", result.CBOM16Path)
	return nil
}

func printCoverageSummary(rep report.Report) {
	if len(rep.Surfaces) > 0 || len(rep.UnsupportedSurfaces) > 0 {
		enabled := strings.Join(rep.Surfaces, ", ")
		if enabled == "" {
			enabled = "none"
		}
		if len(rep.UnsupportedSurfaces) > 0 {
			unsup := make([]string, 0, len(rep.UnsupportedSurfaces))
			for _, s := range rep.UnsupportedSurfaces {
				unsup = append(unsup, s.Surface)
			}
			fmt.Printf("  surfaces: %s (unsupported: %s)\n", enabled, strings.Join(unsup, ", "))
		} else {
			fmt.Printf("  surfaces: %s\n", enabled)
		}
	}
	if rep.Coverage != nil {
		s := rep.Coverage.Summary
		fmt.Printf("  coverage: %s (scanned=%d, skipped=%d, truncated=%d, unreadable=%d, unsupported=%d)\n",
			rep.Coverage.Completeness,
			s.ScannedFiles,
			s.Skipped,
			s.TruncatedFiles,
			s.Unreadable,
			s.UnsupportedFiles,
		)
	}
}
