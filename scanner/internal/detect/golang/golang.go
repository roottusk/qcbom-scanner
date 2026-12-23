// Package golang implements static crypto discovery for Go source.
package golang

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.golang"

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
		re:         regexp.MustCompile(`(?i)"crypto/rsa"`),
		cryptoName: "RSA",
		primitive:  "public_key",
		paramSet:   "",
		confidence: "high",
		signal:     "import:crypto/rsa",
	},
	{
		re:         regexp.MustCompile(`(?i)rsa\.GenerateKey\s*\(`),
		cryptoName: "RSA",
		primitive:  "key_generation",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "api:rsa.GenerateKey",
	},
	{
		re:         regexp.MustCompile(`(?i)"crypto/ecdsa"`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "",
		confidence: "high",
		signal:     "import:crypto/ecdsa",
	},
	{
		re:         regexp.MustCompile(`(?i)ecdsa\.GenerateKey\s*\(`),
		cryptoName: "ECDSA",
		primitive:  "key_generation",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "api:ecdsa.GenerateKey",
	},
	{
		re:         regexp.MustCompile(`(?i)"crypto/tls"`),
		cryptoName: "TLS",
		primitive:  "protocol",
		paramSet:   "",
		confidence: "medium",
		signal:     "import:crypto/tls",
	},
	{
		re:         regexp.MustCompile(`(?i)tls\.(Listen|Dial|Server|Client|Config)\b`),
		cryptoName: "TLS",
		primitive:  "protocol",
		paramSet:   "TLS",
		confidence: "medium",
		signal:     "api:tls.*",
	},
	{
		re:         regexp.MustCompile(`(?i)elliptic\.P256\s*\(|elliptic\.P384\s*\(|elliptic\.P521\s*\(`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "P-256",
		confidence: "high",
		signal:     "api:elliptic.P*",
	},
}

// Detector scans Go source for stdlib crypto APIs.
type Detector struct{}

// New returns a Go source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

// Scan walks .go files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(".go")})
	if err != nil {
		return nil, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	seq := 0
	for _, f := range files {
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
				paramSet := p.paramSet
				if strings.Contains(p.signal, "elliptic.P") {
					switch {
					case strings.Contains(line, "P384"):
						paramSet = "P-384"
					case strings.Contains(line, "P521"):
						paramSet = "P-521"
					default:
						paramSet = "P-256"
					}
				}
				out = append(out, discovery.Evidence{
					ID:         fmt.Sprintf("go_%d", seq),
					Repo:       repo,
					Surface:    discovery.SurfaceSource,
					Location:   discovery.Location{Path: f.Rel, StartLine: &lineNo, Snippet: snippet},
					DetectorID: detectorID,
					Confidence: p.confidence,
					CryptoName: p.cryptoName,
					Primitive:  p.primitive,
					ParamSet:   paramSet,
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
