// Package python implements static crypto discovery for Python source.
package python

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.python"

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
		re:         regexp.MustCompile(`(?i)from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+.*\brsa\b`),
		cryptoName: "RSA",
		primitive:  "public_key",
		paramSet:   "",
		confidence: "high",
		signal:     "import:cryptography.hazmat.asymmetric.rsa",
	},
	{
		re:         regexp.MustCompile(`(?i)rsa\.generate_private_key\s*\(`),
		cryptoName: "RSA",
		primitive:  "key_generation",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "api:rsa.generate_private_key",
	},
	{
		re:         regexp.MustCompile(`(?i)from\s+Crypto\.PublicKey\s+import\s+RSA|from\s+Cryptodome\.PublicKey\s+import\s+RSA`),
		cryptoName: "RSA",
		primitive:  "public_key",
		paramSet:   "",
		confidence: "high",
		signal:     "import:Crypto.PublicKey.RSA",
	},
	{
		re:         regexp.MustCompile(`(?i)RSA\.generate\s*\(`),
		cryptoName: "RSA",
		primitive:  "key_generation",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "api:RSA.generate",
	},
	{
		re:         regexp.MustCompile(`(?i)from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+.*\bec\b`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "",
		confidence: "medium",
		signal:     "import:cryptography.hazmat.asymmetric.ec",
	},
	{
		re:         regexp.MustCompile(`(?i)ec\.generate_private_key\s*\(|SECP256R1\s*\(`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "P-256",
		confidence: "high",
		signal:     "api:ec.generate_private_key",
	},
	{
		re:         regexp.MustCompile(`(?i)algorithms\.RSA|algorithm\s*=\s*["']RS256["']`),
		cryptoName: "RS256",
		primitive:  "signature",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "jwt:RS256",
	},
}

// Detector scans Python source for classical crypto APIs.
type Detector struct{}

// New returns a Python source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

// Scan walks .py files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(".py", ".pyi")})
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
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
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
					ID:         fmt.Sprintf("py_%d", seq),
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
