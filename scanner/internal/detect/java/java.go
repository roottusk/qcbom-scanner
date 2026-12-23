// Package java implements static crypto discovery for Java source (JCA/JCE).
package java

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.java"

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
		re:         regexp.MustCompile(`(?i)KeyPairGenerator\.getInstance\s*\(\s*"RSA"`),
		cryptoName: "RSA",
		primitive:  "key_generation",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "jca:KeyPairGenerator.RSA",
	},
	{
		re:         regexp.MustCompile(`(?i)KeyPairGenerator\.getInstance\s*\(\s*"EC"`),
		cryptoName: "ECDSA",
		primitive:  "key_generation",
		paramSet:   "EC",
		confidence: "high",
		signal:     "jca:KeyPairGenerator.EC",
	},
	{
		re:         regexp.MustCompile(`(?i)Cipher\.getInstance\s*\(\s*"AES/GCM`),
		cryptoName: "AES-GCM",
		primitive:  "symmetric",
		paramSet:   "AES/GCM",
		confidence: "high",
		signal:     "jca:Cipher.AES/GCM",
	},
	{
		re:         regexp.MustCompile(`(?i)Cipher\.getInstance\s*\(\s*"RSA`),
		cryptoName: "RSA",
		primitive:  "encryption",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "jca:Cipher.RSA",
	},
	{
		re:         regexp.MustCompile(`(?i)Signature\.getInstance\s*\(\s*"SHA\d+withRSA"`),
		cryptoName: "RSA",
		primitive:  "signature",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "jca:Signature.SHA*withRSA",
	},
	{
		re:         regexp.MustCompile(`(?i)Signature\.getInstance\s*\(\s*"SHA\d+withECDSA"`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "jca:Signature.SHA*withECDSA",
	},
	{
		re:         regexp.MustCompile(`(?i)KeyGenerator\.getInstance\s*\(\s*"ML-KEM`),
		cryptoName: "ML-KEM",
		primitive:  "kem",
		paramSet:   "ML-KEM",
		confidence: "medium",
		signal:     "jca:KeyGenerator.ML-KEM",
	},
}

var mlkemParamRe = regexp.MustCompile(`(?i)ML-KEM-(512|768|1024)`)

// Detector scans Java source for JCA crypto APIs.
type Detector struct{}

// New returns a Java source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

// Scan walks .java files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(".java")})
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
				if p.cryptoName == "ML-KEM" {
					if m := mlkemParamRe.FindStringSubmatch(line); m != nil {
						paramSet = "ML-KEM-" + m[1]
					}
				}
				out = append(out, discovery.Evidence{
					ID:         fmt.Sprintf("java_%d", seq),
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
