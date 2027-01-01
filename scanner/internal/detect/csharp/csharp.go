// Package csharp implements static crypto discovery for C# / .NET source.
//
// System.Security.Cryptography calls are read across lines. Key size, curve,
// and hash names come from literal arguments when the source states them.
// A crypto API whose algorithm is not visible is an unclassified inventory row.
package csharp

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/callsite"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.csharp"

// Detector scans C# source for System.Security.Cryptography APIs.
type Detector struct{}

// New returns a C# source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

type csType struct {
	name      string
	primitive string
	param     string
}

var types = map[string]csType{
	"RSA":                      {name: "RSA", primitive: "public_key", param: "RSA"},
	"RSACryptoServiceProvider": {name: "RSA", primitive: "public_key", param: "RSA"},
	"RSAOpenSsl":               {name: "RSA", primitive: "public_key", param: "RSA"},
	"ECDsa":                    {name: "ECDSA", primitive: "signature", param: "ECDSA"},
	"ECDsaCng":                 {name: "ECDSA", primitive: "signature", param: "ECDSA"},
	"ECDiffieHellman":          {name: "ECDH", primitive: "key_exchange", param: "ECDH"},
	"ECDiffieHellmanCng":       {name: "ECDH", primitive: "key_exchange", param: "ECDH"},
	"DSA":                      {name: "DSA", primitive: "signature", param: "DSA"},
	"DSACryptoServiceProvider": {name: "DSA", primitive: "signature", param: "DSA"},
	"Aes":                      {name: "AES", primitive: "symmetric", param: "AES"},
	"AesManaged":               {name: "AES", primitive: "symmetric", param: "AES"},
	"AesCryptoServiceProvider": {name: "AES", primitive: "symmetric", param: "AES"},
	"AesGcm":                   {name: "AES-GCM", primitive: "symmetric", param: "AES-GCM"},
	"AesCcm":                   {name: "AES-CCM", primitive: "symmetric", param: "AES-CCM"},
	"TripleDES":                {name: "3DES", primitive: "symmetric", param: "3DES"},
	"SHA256":                   {name: "SHA-256", primitive: "hash", param: "SHA-256"},
	"SHA384":                   {name: "SHA-384", primitive: "hash", param: "SHA-384"},
	"SHA512":                   {name: "SHA-512", primitive: "hash", param: "SHA-512"},
	"SHA1":                     {name: "SHA-1", primitive: "hash", param: "SHA-1"},
	"MD5":                      {name: "MD5", primitive: "hash", param: "MD5"},
	"HMACSHA256":               {name: "HMAC", primitive: "mac", param: "HMAC-SHA256"},
	"HMACSHA384":               {name: "HMAC", primitive: "mac", param: "HMAC-SHA384"},
	"HMACSHA512":               {name: "HMAC", primitive: "mac", param: "HMAC-SHA512"},
	"HMACSHA1":                 {name: "HMAC", primitive: "mac", param: "HMAC-SHA1"},
	"HMACMD5":                  {name: "HMAC", primitive: "mac", param: "HMAC-MD5"},
	"Rfc2898DeriveBytes":       {name: "PBKDF2", primitive: "kdf", param: "PBKDF2"},
}

var factories = map[string]bool{
	"Create": true, "HashData": true, "CreateEncryptor": true, "CreateDecryptor": true,
	"SignData": true, "VerifyData": true, "SignHash": true, "VerifyHash": true,
	"Encrypt": true, "Decrypt": true, "ComputeHash": true, "DeriveKeyMaterial": true,
	"TryExportSubjectPublicKeyInfo": false,
}

// Scan walks .cs files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	ev, _, err := d.ScanWithCoverage(root)
	return ev, err
}

// ScanWithCoverage walks .cs files under root and emits evidence plus file coverage.
func (d *Detector) ScanWithCoverage(root string) ([]discovery.Evidence, walk.FileCoverage, error) {
	files, cov, err := callsite.ReadSourcesWithCoverage(root, callsite.LangCSharp, []string{".cs"}, nil)
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	seq := 0
	for _, f := range files {
		if !usesCrypto(f) {
			// Still scan: fixtures import System.Security.Cryptography.
			// Files with no crypto using and no known type name are skipped
			// only when no catalog type appears, to avoid matching unrelated Create().
		}
		typeByVar := csharpVarTypes(f)
		for _, call := range f.Parse.Calls {
			hit, ok := matchCSharp(call, typeByVar, f.Parse)
			if !ok {
				continue
			}
			seq++
			line := call.StartLine
			end := call.EndLine
			signals := map[string]string{
				"match": hit.signal, "api": call.Callee, "operation": hit.operation, "library": "System.Security.Cryptography",
			}
			conf := "high"
			if hit.unknown {
				signals["algorithm"] = "not-visible"
				conf = "medium"
			}
			out = append(out, discovery.Evidence{
				ID: fmt.Sprintf("cs_%d", seq), Repo: repo, Surface: discovery.SurfaceSource,
				Location:   discovery.Location{Path: f.Rel, StartLine: &line, EndLine: &end, Snippet: call.Snippet},
				DetectorID: detectorID, Confidence: conf, CryptoName: hit.name,
				Primitive: hit.primitive, ParamSet: hit.param, RawSignals: signals,
			})
		}
	}
	return out, cov, nil
}

type csHit struct {
	name, primitive, param, signal, operation string
	unknown                                   bool
}

func usesCrypto(f callsite.SourceFile) bool {
	for _, imp := range f.Parse.Imports {
		if strings.Contains(imp.Path, "System.Security.Cryptography") {
			return true
		}
	}
	return strings.Contains(f.Text, "System.Security.Cryptography")
}

func csharpVarTypes(f callsite.SourceFile) map[string]string {
	out := map[string]string{}
	for _, b := range f.Parse.Bindings {
		if typ := typeFromCall(b.Call); typ != "" {
			out[b.Name] = typ
		}
	}
	// using RSA rsa = RSA.Create(...) is captured as a binding when the
	// lexer sees rsa = RSA.Create. Also catch "RSA name" declarations by
	// scanning tokens lightly via bindings only.
	return out
}

func typeFromCall(callee string) string {
	typ := callsite.LastSegment(callsite.Receiver(callee))
	if typ == "" {
		typ = callsite.LastSegment(callee)
	}
	if _, ok := types[typ]; ok {
		return typ
	}
	return ""
}

func matchCSharp(call callsite.Call, typeByVar map[string]string, parsed callsite.File) (csHit, bool) {
	method := callsite.LastSegment(call.Callee)
	recv := callsite.Receiver(call.Callee)
	typ := callsite.LastSegment(recv)
	if typ == "" {
		typ = method // constructor recorded as the type name
	}
	if mapped, ok := typeByVar[recv]; ok {
		typ = mapped
	}
	if mapped, ok := typeByVar[typ]; ok {
		typ = mapped
	}

	spec, known := types[typ]
	if !known {
		// HashAlgorithm.Create("SHA256") or Create(name)
		if (typ == "HashAlgorithm" || typ == "HMAC" || typ == "SymmetricAlgorithm" || typ == "AsymmetricAlgorithm") && method == "Create" {
			return factoryByName(call, typ), true
		}
		return csHit{}, false
	}
	if recv != "" && method != typ && !factories[method] && method != "Create" {
		// Constructor is the type itself: new AesGcm(...). Method calls must be known operations.
		if method != typ {
			return csHit{}, false
		}
	}

	hit := csHit{name: spec.name, primitive: spec.primitive, param: spec.param, signal: "api:" + typ + "." + method, operation: operationOf(method, recv == "")}
	applyCSParams(&hit, call, spec)
	if method == "Create" && (typ == "HashAlgorithm" || typ == "SymmetricAlgorithm") {
		return factoryByName(call, typ), true
	}
	_ = parsed
	return hit, true
}

func factoryByName(call callsite.Call, typ string) csHit {
	hit := csHit{signal: "api:" + typ + ".Create", operation: "create", primitive: "unknown"}
	arg, ok := call.ArgLiteral("", 0)
	if ok && arg.IsString && arg.Literal != "" {
		r := callsite.ReadAlgorithm(arg.Literal)
		hit.name, hit.param, hit.primitive = r.Name, r.ParamSet, r.Primitive
		return hit
	}
	if ok && arg.Name == "" && !arg.IsString {
		hit.name, hit.unknown, hit.primitive = typ+".Create", true, "unknown"
		return hit
	}
	if !ok || (!arg.IsString && arg.Name != "") {
		hit.name, hit.unknown, hit.primitive = typ+".Create", true, "unknown"
		return hit
	}
	// Create() with no argument uses the platform default; algorithm is not stated.
	hit.name, hit.unknown, hit.primitive = typ+".Create", true, "unknown"
	return hit
}

func applyCSParams(hit *csHit, call callsite.Call, spec csType) {
	method := callsite.LastSegment(call.Callee)
	if method == "Create" || callsite.Receiver(call.Callee) == "" {
		if arg, ok := call.ArgLiteral("", 0); ok {
			if arg.IsNumber && (spec.name == "RSA" || spec.name == "DSA") {
				hit.param = callsite.KeyBits(spec.name, arg.Literal)
			}
			curveSrc := arg.Name
			if curveSrc == "" {
				curveSrc = arg.Call
			}
			if curveSrc == "" && arg.IsString {
				curveSrc = arg.Literal
			}
			if curveSrc != "" {
				if c := callsite.ReadCurve(curveSrc); c != "" {
					hit.param = c
				}
			}
		}
	}
}

func operationOf(method string, ctor bool) string {
	switch method {
	case "Create", "RSACryptoServiceProvider", "ECDsaCng":
		return "generate-key"
	case "SignData", "SignHash":
		return "sign"
	case "VerifyData", "VerifyHash":
		return "verify"
	case "Encrypt", "CreateEncryptor":
		return "encrypt"
	case "Decrypt", "CreateDecryptor":
		return "decrypt"
	case "HashData", "ComputeHash":
		return "hash"
	case "DeriveKeyMaterial":
		return "key-agreement"
	}
	if ctor {
		return "construct"
	}
	return method
}

var _ discovery.Detector = (*Detector)(nil)
