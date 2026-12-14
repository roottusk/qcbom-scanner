// Package csharp implements static crypto discovery for C# / .NET source.
package csharp

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.csharp"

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
		re:         regexp.MustCompile(`(?i)\bRSA\.Create\s*\(`),
		cryptoName: "RSA",
		primitive:  "key_generation",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "api:RSA.Create",
	},
	{
		re:         regexp.MustCompile(`(?i)new\s+RSACryptoServiceProvider\s*\(`),
		cryptoName: "RSA",
		primitive:  "key_generation",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "api:RSACryptoServiceProvider",
	},
	{
		re:         regexp.MustCompile(`(?i)\bRSA\.(Encrypt|Decrypt|SignData|VerifyData|SignHash|VerifyHash)\s*\(`),
		cryptoName: "RSA",
		primitive:  "public_key",
		paramSet:   "RSA",
		confidence: "high",
		signal:     "api:RSA.*",
	},
	{
		re:         regexp.MustCompile(`(?i)\bECDsa\.Create\s*\(`),
		cryptoName: "ECDSA",
		primitive:  "key_generation",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "api:ECDsa.Create",
	},
	{
		re:         regexp.MustCompile(`(?i)new\s+ECDsaCng\s*\(`),
		cryptoName: "ECDSA",
		primitive:  "key_generation",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "api:ECDsaCng",
	},
	{
		re:         regexp.MustCompile(`(?i)\bECDsa\.(SignData|VerifyData|SignHash|VerifyHash)\s*\(`),
		cryptoName: "ECDSA",
		primitive:  "signature",
		paramSet:   "ECDSA",
		confidence: "high",
		signal:     "api:ECDsa.*",
	},
	{
		re:         regexp.MustCompile(`(?i)\bECDiffieHellman\.Create\s*\(`),
		cryptoName: "ECDH",
		primitive:  "key_exchange",
		paramSet:   "ECDH",
		confidence: "high",
		signal:     "api:ECDiffieHellman.Create",
	},
	{
		re:         regexp.MustCompile(`(?i)new\s+ECDiffieHellmanCng\s*\(`),
		cryptoName: "ECDH",
		primitive:  "key_exchange",
		paramSet:   "ECDH",
		confidence: "high",
		signal:     "api:ECDiffieHellmanCng",
	},
	{
		re:         regexp.MustCompile(`(?i)\bAes\.Create\s*\(`),
		cryptoName: "AES",
		primitive:  "symmetric",
		paramSet:   "AES",
		confidence: "high",
		signal:     "api:Aes.Create",
	},
	{
		re:         regexp.MustCompile(`(?i)new\s+AesGcm\s*\(`),
		cryptoName: "AES-GCM",
		primitive:  "symmetric",
		paramSet:   "AES/GCM",
		confidence: "high",
		signal:     "api:AesGcm",
	},
	{
		re:         regexp.MustCompile(`(?i)\bSHA256\.(Create|HashData)\s*\(`),
		cryptoName: "SHA256",
		primitive:  "hash",
		paramSet:   "SHA-256",
		confidence: "high",
		signal:     "api:SHA256.*",
	},
	{
		re:         regexp.MustCompile(`(?i)\bSHA384\.(Create|HashData)\s*\(`),
		cryptoName: "SHA-384",
		primitive:  "hash",
		paramSet:   "SHA-384",
		confidence: "high",
		signal:     "api:SHA384.*",
	},
	{
		re:         regexp.MustCompile(`(?i)\bSHA512\.(Create|HashData)\s*\(`),
		cryptoName: "SHA-512",
		primitive:  "hash",
		paramSet:   "SHA-512",
		confidence: "high",
		signal:     "api:SHA512.*",
	},
	{
		re:         regexp.MustCompile(`(?i)new\s+HMACSHA256\s*\(`),
		cryptoName: "HMAC",
		primitive:  "hash",
		paramSet:   "HMAC-SHA256",
		confidence: "high",
		signal:     "api:HMACSHA256",
	},
	{
		re:         regexp.MustCompile(`(?i)new\s+HMACSHA512\s*\(`),
		cryptoName: "HMAC",
		primitive:  "hash",
		paramSet:   "HMAC-SHA512",
		confidence: "high",
		signal:     "api:HMACSHA512",
	},
	{
		re:         regexp.MustCompile(`(?i)\bDSA\.Create\s*\(`),
		cryptoName: "DSA",
		primitive:  "signature",
		paramSet:   "DSA",
		confidence: "medium",
		signal:     "api:DSA.Create",
	},
}

// Detector scans C# source for System.Security.Cryptography APIs.
type Detector struct{}

// New returns a C# source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

// Scan walks .cs files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	files, err := walk.Walk(root, walk.Options{Exts: walk.ExtSet(".cs")})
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
				out = append(out, discovery.Evidence{
					ID:         fmt.Sprintf("cs_%d", seq),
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
