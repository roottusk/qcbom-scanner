package cli

import (
	"fmt"
	"strings"
)

// Version is the CLI version string. GoReleaser overrides it via:
// -X github.com/roottusk/qcbom-scanner/scanner/internal/cli.Version={{.Version}}
var Version = "0.1.0-discovery"

// Execute routes CLI subcommands. Args are os.Args[1:].
func Execute(args []string) error {
	if len(args) == 0 {
		printUsage()
		return fmt.Errorf("missing subcommand")
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "report":
		return runReport(args[1:])
	case "ingest":
		return runIngest(args[1:])
	case "version", "--version", "-V":
		fmt.Printf("qcbom %s\n", Version)
		return nil
	case "help", "--help", "-h":
		printUsage()
		return nil
	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Print(strings.TrimSpace(`
qcbom — Cryptographic Bill of Materials scanner

Usage:
  qcbom scan   <path> [--out <dir>]   Discover crypto; write report + findings + CBOM (1.7 and 1.6)
  qcbom report <path> [--out <dir>]   Same pipeline with a human summary
  qcbom report --from <report.json>   Summarize an existing report
  qcbom ingest --org NAME             List/clone/scan a GitHub org (public + private if authed)
  qcbom ingest --user NAME            Same for a GitHub user account
  qcbom version                       Print CLI version
  qcbom help                          Show this help
  qcbom ingest --help                 Ingest flags (--limit, --out, --cache)

MVP notes:
  - Detectors: Python, Java, TypeScript/JavaScript, Go, C# source + lockfile hints.
  - Image/binary surfaces are stubs (empty).
  - Findings are a crypto inventory with migration-planning classification
    via the versioned nist_pqc ruleset (not urgent “quantum risk” alerts).
  - CNSA compliance tags are reserved for a later enterprise phase.
`) + "\n")
}
