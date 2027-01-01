// Package lockfile implements light dependency-name crypto hints.
package lockfile

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "lockfile.multi"

// Known dependency names that imply crypto usage (lower confidence).
type hint struct {
	needle     string // case-insensitive substring match in file text
	cryptoName string
	primitive  string
	paramSet   string
}

var hints = []hint{
	{needle: "jsonwebtoken", cryptoName: "JWT", primitive: "signature", paramSet: ""},
	{needle: `"bcrypt"`, cryptoName: "bcrypt", primitive: "kdf", paramSet: ""},
	// Prefer precise needles so NuGet BouncyCastle.Cryptography does not look like pip cryptography.
	{needle: "cryptography==", cryptoName: "cryptography", primitive: "library", paramSet: ""},
	{needle: `"cryptography"`, cryptoName: "cryptography", primitive: "library", paramSet: ""},
	{needle: "cryptography>=", cryptoName: "cryptography", primitive: "library", paramSet: ""},
	{needle: "pyjwt", cryptoName: "JWT", primitive: "signature", paramSet: ""},
	{needle: "bouncycastle", cryptoName: "BouncyCastle", primitive: "library", paramSet: ""},
	{needle: "bcprov-", cryptoName: "BouncyCastle", primitive: "library", paramSet: ""},
	{needle: "libsodium", cryptoName: "libsodium", primitive: "library", paramSet: ""},
	{needle: `"crypto-js"`, cryptoName: "crypto-js", primitive: "library", paramSet: ""},
	{needle: "node-forge", cryptoName: "node-forge", primitive: "library", paramSet: ""},
	{needle: "python-jose", cryptoName: "JWT", primitive: "signature", paramSet: ""},
}

// Detector scans common lockfiles / manifests for crypto-related dependency names.
type Detector struct{}

// New returns a lockfile hint detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceLockfile }

// Scan looks at npm/pip/Maven/NuGet-style manifests.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	ev, _, err := d.ScanWithCoverage(root)
	return ev, err
}

// ScanWithCoverage looks at npm/pip/Maven/NuGet-style manifests and records file coverage.
func (d *Detector) ScanWithCoverage(root string) ([]discovery.Evidence, walk.FileCoverage, error) {
	files, err := walk.Walk(root, walk.Options{
		Exts: walk.ExtSet(".csproj"),
		Names: walk.NameSet(
			"package-lock.json",
			"package.json",
			"yarn.lock",
			"pnpm-lock.yaml",
			"requirements.txt",
			"poetry.lock",
			"Pipfile.lock",
			"Pipfile",
			"pom.xml",
			"build.gradle",
			"build.gradle.kts",
			"go.sum",
			"Cargo.lock",
			"packages.lock.json",
			"packages.config",
			"Directory.Packages.props",
		),
	})
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	var cov walk.FileCoverage
	seq := 0
	seen := map[string]struct{}{}

	for _, f := range files {
		res, err := walk.ReadFile(f.Abs)
		if err != nil {
			cov.Unreadable = append(cov.Unreadable, walk.Entry{
				Path:   f.Rel,
				Kind:   "file",
				Reason: walk.FormatReadError(err),
			})
			continue
		}
		cov.Scanned = append(cov.Scanned, f.Rel)
		if res.Truncated {
			cov.Truncated = append(cov.Truncated, walk.TruncatedEntry{
				Path:       f.Rel,
				SizeBytes:  res.SizeBytes,
				LimitBytes: walk.MaxFileBytes,
				Reason:     walk.FormatTruncatedReason(res.SizeBytes, walk.MaxFileBytes),
			})
		}
		lines := walk.SplitLines(res.Data)
		textLower := strings.ToLower(strings.Join(lines, "\n"))
		for _, h := range hints {
			needle := strings.ToLower(h.needle)
			if !strings.Contains(textLower, needle) {
				continue
			}
			key := f.Rel + "|" + h.cryptoName + "|" + needle
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			lineNo, snippet := findLine(lines, h.needle)
			seq++
			var start *int
			if lineNo > 0 {
				start = &lineNo
			}
			out = append(out, discovery.Evidence{
				ID:         fmt.Sprintf("lock_%d", seq),
				Repo:       repo,
				Surface:    discovery.SurfaceLockfile,
				Location:   discovery.Location{Path: f.Rel, StartLine: start, Snippet: snippet},
				DetectorID: detectorID,
				Confidence: "low",
				CryptoName: h.cryptoName,
				Primitive:  h.primitive,
				ParamSet:   h.paramSet,
				RawSignals: map[string]string{
					"match":    "dep:" + strings.Trim(h.needle, `"`),
					"manifest": f.Name,
				},
			})
		}
	}
	return out, cov, nil
}

func findLine(lines []string, needle string) (int, string) {
	n := strings.ToLower(needle)
	for i, line := range lines {
		if strings.Contains(strings.ToLower(line), n) {
			s := strings.TrimSpace(line)
			if len(s) > 120 {
				s = s[:117] + "..."
			}
			return i + 1, s
		}
	}
	return 0, ""
}

var _ discovery.Detector = (*Detector)(nil)
