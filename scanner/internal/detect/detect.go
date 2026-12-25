// Package detect wires language call-site detectors and lockfile hints
// (Python, Java, TS/JS, Go, C#).
//
// Image and binary surfaces stay as stubs in the discovery package.
package detect

import (
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/csharp"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/golang"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/java"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/lockfile"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/python"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/typescript"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

// Default returns the MVP detector set (source + lockfile).
// Callers should also append discovery image/binary stubs if desired.
func Default() []discovery.Detector {
	return []discovery.Detector{
		python.New(),
		java.New(),
		typescript.New(),
		golang.New(),
		csharp.New(),
		lockfile.New(),
	}
}

// All returns MVP detectors plus image/binary stubs (empty results).
func All() []discovery.Detector {
	d := Default()
	d = append(d, discovery.ImageStub(), discovery.BinaryStub())
	return d
}
