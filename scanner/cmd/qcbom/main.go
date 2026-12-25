// Command qcbom is the QCBOM Scanner CLI.
//
// Plain language: this tool walks a local path or retained GitHub clones,
// inventories cryptographic usage, builds a Cryptographic Bill of Materials
// (CBOM), and classifies each finding for migration planning under a NIST PQC
// ruleset — inventory + debt, not urgent “quantum risk right now.”
package main

import (
	"fmt"
	"os"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cli"
)

func main() {
	if err := cli.Execute(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "qcbom: %v\n", err)
		os.Exit(1)
	}
}
