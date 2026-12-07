// Command qcbom is the QCBOM Scanner CLI.
//
// Plain language: this tool walks a local path (or later a GitHub clone),
// finds cryptographic usage, builds a Cryptographic Bill of Materials (CBOM),
// and judges each finding against a NIST PQC readiness ruleset.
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
