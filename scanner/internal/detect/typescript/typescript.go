// Package typescript implements static crypto discovery for TypeScript/JavaScript.
package typescript

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.typescript"

type pattern struct {
	re         *regexp.Regexp
	cryptoName string
	primitive  string
	paramSet   string
	confidence string
	signal     string
}

var patterns = []pattern{
	{
		re:         regexp.MustCompile(`(?i)algorithm\s*:\s*["']RS256["']`),
		cryptoName: "RS256",
		primitive:  "signature",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "jwt:algorithm.RS256",
	},
	{
		re:         regexp.MustCompile(`(?i)algorithm\s*:\s*["']ES256["']`),
		cryptoName: "ES256",
		primitive:  "signature",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "jwt:algorithm.ES256",
	},
	{
		re:         regexp.MustCompile(`(?i)createSign\s*\(\s*["']RSA-SHA`),
		cryptoName: "RSA",
		primitive:  "signature",
		paramSet:   "RSA-SHA",
		confidence: "high",
		signal:     "node:crypto.createSign.RSA-SHA",
	},
	{
		re:         regexp.MustCompile(`(?i)createSign\s*\(\s*["']SHA\d+withECDSA["']|createSign\s*\(\s*["']ecdsa-with`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "node:crypto.createSign.ECDSA",
	},
	{
		re:         regexp.MustCompile(`(?i)createHash\s*\(\s*["']sha256["']`),
		cryptoName: "SHA-256",
		primitive:  "hash",
		paramSet:   "SHA-256",
		confidence: "medium",
		signal:     "node:crypto.createHash.sha256",
	},
	{
		re:         regexp.MustCompile(`(?i)from\s+["']jsonwebtoken["']|require\s*\(\s*["']jsonwebtoken["']\s*\)`),
		cryptoName: "JWT",
		primitive:  "signature",
		paramSet:   "",
		confidence: "low",
		signal:     "import:jsonwebtoken",
	},
	{
		re:         regexp.MustCompile(`(?i)subtle\.sign\s*\(|crypto\.subtle`),
		cryptoName: "WebCrypto",
		primitive:  "unknown",
		paramSet:   "",
		confidence: "low",
		signal:     "api:crypto.subtle",
	},
}

// Detector scans TS/JS source for Node crypto / JWT patterns.
type Detector struct{}

// New returns a TypeScript/JavaScript source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

// Scan walks .ts/.tsx/.js/.jsx/.mjs/.cjs files under root.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	files, err := walk.Walk(root, walk.Options{
		Exts: walk.ExtSet(".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"),
	})
	if err != nil {
		return nil, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	seq := 0
	for _, f := range files {
		// Skip declaration-only and minified-ish names lightly.
		if strings.HasSuffix(f.Name, ".d.ts") {
			continue
		}
		lines, err := walk.ReadLines(f.Abs)
		if err != nil {
			continue
		}
		for i, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			for _, p := range patterns {
				if !p.re.MatchString(line) {
					continue
				}
				seq++
				lineNo := i + 1
				snippet := trimSnippet(line)
				out = append(out, discovery.Evidence{
					ID:         fmt.Sprintf("ts_%d", seq),
					Repo:       repo,
					Surface:    discovery.SurfaceSource,
					Location:   discovery.Location{Path: f.Rel, StartLine: &lineNo, Snippet: snippet},
					DetectorID: detectorID,
					Confidence: p.confidence,
					CryptoName: p.cryptoName,
					Primitive:  p.primitive,
					ParamSet:   p.paramSet,
					RawSignals: map[string]string{"match": p.signal, "line": strings.TrimSpace(line)},
				})
			}
		}
	}
	return out, nil
}

func trimSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

var _ discovery.Detector = (*Detector)(nil)
