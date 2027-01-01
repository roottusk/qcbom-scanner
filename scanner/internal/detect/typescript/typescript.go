// Package typescript implements static crypto discovery for TypeScript/JavaScript.
//
// Node crypto, jsonwebtoken, and jose calls are read across lines. Algorithm
// names come from literal arguments or from algorithm/alg fields in the call.
// A crypto call whose algorithm is not visible is an unclassified inventory row.
package typescript

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/callsite"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.typescript"

// Detector scans TS/JS source for Node crypto, jsonwebtoken, and jose calls.
type Detector struct{}

// New returns a TypeScript/JavaScript source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

type nodeAPI struct {
	name      string
	operation string
	primitive string
	algPos    int
	algKeys   []string
	needsAlg  bool
	fixed     string
}

var nodeAPIs = map[string]nodeAPI{
	"createHash":          {name: "createHash", operation: "hash", primitive: "hash", algPos: 0, needsAlg: true},
	"createHmac":          {name: "createHmac", operation: "mac", primitive: "mac", algPos: 0, needsAlg: true},
	"createSign":          {name: "createSign", operation: "sign", primitive: "signature", algPos: 0, needsAlg: true},
	"createVerify":        {name: "createVerify", operation: "verify", primitive: "signature", algPos: 0, needsAlg: true},
	"createCipheriv":      {name: "createCipheriv", operation: "encrypt", primitive: "symmetric", algPos: 0, needsAlg: true},
	"createDecipheriv":    {name: "createDecipheriv", operation: "decrypt", primitive: "symmetric", algPos: 0, needsAlg: true},
	"createCipher":        {name: "createCipher", operation: "encrypt", primitive: "symmetric", algPos: 0, needsAlg: true},
	"createDecipher":      {name: "createDecipher", operation: "decrypt", primitive: "symmetric", algPos: 0, needsAlg: true},
	"createECDH":          {name: "createECDH", operation: "key-agreement", primitive: "key_exchange", algPos: 0, needsAlg: true},
	"createDiffieHellman": {name: "createDiffieHellman", operation: "key-agreement", primitive: "key_exchange", algPos: 0, fixed: "DH"},
	"getDiffieHellman":    {name: "getDiffieHellman", operation: "key-agreement", primitive: "key_exchange", algPos: 0, needsAlg: true},
	"pbkdf2":              {name: "pbkdf2", operation: "kdf", primitive: "kdf", algPos: 4, algKeys: []string{"digest"}, needsAlg: true},
	"pbkdf2Sync":          {name: "pbkdf2Sync", operation: "kdf", primitive: "kdf", algPos: 4, algKeys: []string{"digest"}, needsAlg: true},
	"scrypt":              {name: "scrypt", operation: "kdf", primitive: "kdf", fixed: "scrypt"},
	"scryptSync":          {name: "scryptSync", operation: "kdf", primitive: "kdf", fixed: "scrypt"},
	"hkdf":                {name: "hkdf", operation: "kdf", primitive: "kdf", algPos: 0, needsAlg: true},
	"hkdfSync":            {name: "hkdfSync", operation: "kdf", primitive: "kdf", algPos: 0, needsAlg: true},
	"generateKeyPair":     {name: "generateKeyPair", operation: "generate-key", primitive: "key_generation", algPos: 0, needsAlg: true},
	"generateKeyPairSync": {name: "generateKeyPairSync", operation: "generate-key", primitive: "key_generation", algPos: 0, needsAlg: true},
	"sign":                {name: "sign", operation: "sign", primitive: "signature", algPos: 0, needsAlg: true},
	"verify":              {name: "verify", operation: "verify", primitive: "signature", algPos: 0, needsAlg: true},
	"publicEncrypt":       {name: "publicEncrypt", operation: "encrypt", primitive: "encryption", fixed: "RSA"},
	"privateDecrypt":      {name: "privateDecrypt", operation: "decrypt", primitive: "encryption", fixed: "RSA"},
	"diffieHellman":       {name: "diffieHellman", operation: "key-agreement", primitive: "key_exchange", fixed: "DH"},
}

var jwtMethods = map[string]string{
	"sign": "sign", "verify": "verify", "decode": "decode",
}

var joseCtors = map[string]string{
	"SignJWT": "sign", "jwtVerify": "verify", "EncryptJWT": "encrypt", "jwtDecrypt": "decrypt",
	"CompactSign": "sign", "compactVerify": "verify", "FlattenedSign": "sign",
	"CompactEncrypt": "encrypt", "flattenedVerify": "verify",
}

// Scan walks TS/JS files under root.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	ev, _, err := d.ScanWithCoverage(root)
	return ev, err
}

// ScanWithCoverage walks TS/JS files under root and emits evidence plus file coverage.
func (d *Detector) ScanWithCoverage(root string) ([]discovery.Evidence, walk.FileCoverage, error) {
	files, cov, err := callsite.ReadSourcesWithCoverage(root, callsite.LangJS, []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}, func(name string) (bool, string) {
		if strings.HasSuffix(strings.ToLower(name), ".d.ts") {
			return true, "excluded TypeScript declaration file (*.d.ts)"
		}
		return false, ""
	})
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	seq := 0
	for _, f := range files {
		locals := jsLocals(f.Parse)
		strs := callsite.StringBindings(f.Parse.Bindings)
		cryptoish := importsCrypto(f.Parse.Imports) || len(locals) > 0
		for _, call := range f.Parse.Calls {
			hit, ok := matchJS(call, locals, strs, cryptoish, f.Text)
			if !ok {
				continue
			}
			seq++
			lineNo := call.StartLine
			end := call.EndLine
			signals := map[string]string{
				"match": hit.signal, "api": call.Callee, "operation": hit.operation, "library": hit.library,
			}
			conf := hit.confidence
			if hit.unknown {
				signals["algorithm"] = "not-visible"
				conf = "medium"
			}
			out = append(out, discovery.Evidence{
				ID: fmt.Sprintf("ts_%d", seq), Repo: repo, Surface: discovery.SurfaceSource,
				Location:   discovery.Location{Path: f.Rel, StartLine: &lineNo, EndLine: &end, Snippet: call.Snippet},
				DetectorID: detectorID, Confidence: conf, CryptoName: hit.name,
				Primitive: hit.primitive, ParamSet: hit.param, RawSignals: signals,
			})
		}
	}
	return out, cov, nil
}

type jsHit struct {
	name, primitive, param, confidence, signal, operation, library string
	unknown                                                        bool
}

func jsLocals(parsed callsite.File) map[string]string {
	// local name -> library role: node, jwt, jose
	locals := map[string]string{}
	for _, imp := range parsed.Imports {
		role := libRole(imp.Path)
		if role == "" {
			continue
		}
		if imp.Alias != "" && imp.Alias != imp.Path {
			locals[imp.Alias] = role
		}
		for _, n := range imp.Names {
			locals[n] = role
		}
		// bare require recorded with Alias == path; callers use the assigned binding.
	}
	for _, b := range parsed.Bindings {
		if b.Call == "require" {
			// require path is not on the binding; scan is best-effort via imports.
			continue
		}
	}
	// const crypto = require("crypto") — binding Call is require, path from source nearby is handled below.
	return locals
}

func libRole(path string) string {
	p := strings.TrimPrefix(path, "node:")
	switch p {
	case "crypto", "crypto/promises":
		return "node"
	case "jsonwebtoken":
		return "jwt"
	case "jose":
		return "jose"
	}
	if strings.HasPrefix(p, "jose/") {
		return "jose"
	}
	return ""
}

func importsCrypto(imports []callsite.Import) bool {
	for _, imp := range imports {
		if libRole(imp.Path) != "" {
			return true
		}
	}
	return false
}

func matchJS(call callsite.Call, locals, strs map[string]string, cryptoish bool, src string) (jsHit, bool) {
	method := callsite.LastSegment(call.Callee)
	recv := callsite.Receiver(call.Callee)
	role := locals[method]
	if recv != "" {
		if r, ok := locals[callsite.LastSegment(recv)]; ok {
			role = r
		} else if r, ok := locals[recv]; ok {
			role = r
		}
	}
	// Direct imported function: createHash(...)
	if role == "" {
		if r, ok := locals[method]; ok && recv == "" {
			role = r
		}
	}
	if role == "" && cryptoish {
		if _, ok := nodeAPIs[method]; ok {
			role = "node"
		}
		if _, ok := jwtMethods[method]; ok && (recv == "jwt" || strings.Contains(strings.ToLower(recv), "jwt")) {
			role = "jwt"
		}
		if _, ok := joseCtors[method]; ok {
			role = "jose"
		}
	}
	// require("crypto").createHash — callee may be createHash with empty role if require wasn't bound.
	if role == "" {
		if _, ok := nodeAPIs[method]; ok && (strings.Contains(src, "crypto") || strings.Contains(src, "node:crypto")) {
			role = "node"
		}
	}

	if spec, ok := nodeAPIs[method]; ok && isNodeCall(call, role, locals) {
		return nodeHit(call, spec, strs), true
	}
	if _, ok := jwtMethods[method]; ok && (role == "jwt" || recv == "jwt" || strings.HasSuffix(recv, "jwt")) {
		return jwtHit(call, method, strs), true
	}
	if op, ok := joseCtors[method]; ok && (role == "jose" || role == "" && strings.Contains(src, "jose")) {
		return joseHit(call, method, op, strs, src), true
	}
	// subtle.digest("SHA-256") / crypto.subtle.sign
	if strings.Contains(call.Callee, "subtle.") {
		return subtleHit(call, method, strs), true
	}
	return jsHit{}, false
}

func isNodeCall(call callsite.Call, role string, locals map[string]string) bool {
	method := callsite.LastSegment(call.Callee)
	recv := callsite.Receiver(call.Callee)
	if role == "node" {
		// A method such as sign/verify is Node crypto only on the crypto module,
		// not on an arbitrary object that happens to have a sign method.
		if recv == "" {
			return locals[method] == "node"
		}
		return locals[callsite.LastSegment(recv)] == "node" || recv == "crypto" || strings.HasSuffix(recv, ".crypto")
	}
	if recv == "crypto" || strings.HasSuffix(recv, ".crypto") || recv == "cryptoPromises" {
		_, known := nodeAPIs[method]
		return known
	}
	return false
}

func nodeHit(call callsite.Call, spec nodeAPI, strs map[string]string) jsHit {
	hit := jsHit{operation: spec.operation, primitive: spec.primitive, confidence: "high", signal: "node:crypto." + spec.name, library: "node:crypto"}
	if spec.fixed != "" && !spec.needsAlg {
		r := callsite.ReadAlgorithm(spec.fixed)
		hit.name, hit.param = r.Name, r.ParamSet
		if spec.name == "generateKeyPair" || spec.name == "generateKeyPairSync" {
			// fixed empty; handled below
		} else {
			applyKeyOptions(&hit, call, strs)
			return hit
		}
	}
	lit := ""
	visible := false
	for _, k := range spec.algKeys {
		if v := callsite.NamedLiteral(call.RawArgs, k); v != "" {
			lit, visible = v, true
		}
	}
	if !visible {
		if arg, ok := call.ArgLiteral("", spec.algPos); ok {
			lit, visible = callsite.ResolveArg(arg, strs)
		}
	}
	if spec.name == "generateKeyPair" || spec.name == "generateKeyPairSync" {
		if !visible || lit == "" {
			hit.name, hit.primitive, hit.unknown = call.Callee, "unknown", true
			return hit
		}
		r := callsite.ReadAlgorithm(lit)
		hit.name, hit.param, hit.primitive = r.Name, r.ParamSet, "key_generation"
		applyKeyOptions(&hit, call, strs)
		return hit
	}
	if !visible || lit == "" {
		hit.name, hit.primitive, hit.unknown = call.Callee, "unknown", true
		return hit
	}
	r := callsite.ReadAlgorithm(lit)
	hit.name, hit.param = r.Name, r.ParamSet
	if r.Primitive != "" && r.Primitive != "unknown" {
		hit.primitive = r.Primitive
	}
	// Node hash names are often "RSA-SHA256".
	if strings.Contains(strings.ToUpper(lit), "RSA") {
		hit.name = "RSA"
		hit.param = lit
		hit.primitive = spec.primitive
	}
	if strings.Contains(strings.ToUpper(lit), "ECDSA") || strings.HasPrefix(strings.ToLower(lit), "ecdsa") {
		hit.name = "ECDSA"
		hit.param = lit
	}
	applyKeyOptions(&hit, call, strs)
	return hit
}

func applyKeyOptions(hit *jsHit, call callsite.Call, strs map[string]string) {
	if v := callsite.NamedLiteral(call.RawArgs, "modulusLength", "namedCurve"); v != "" {
		if c := callsite.ReadCurve(v); c != "" {
			hit.param = c
		} else if hit.name == "RSA" || strings.EqualFold(hit.name, "rsa") {
			hit.param = callsite.KeyBits("RSA", v)
			hit.name = "RSA"
		}
	}
	// modulusLength: 2048 is a number, NamedLiteral only sees strings. Scan raw.
	if bits := numberField(call.RawArgs, "modulusLength"); bits != "" && (hit.name == "RSA" || hit.name == "rsa") {
		hit.name = "RSA"
		hit.param = callsite.KeyBits("RSA", bits)
	}
	if curve := stringField(call.RawArgs, "namedCurve"); curve != "" {
		if c := callsite.ReadCurve(curve); c != "" {
			hit.param = c
		}
	}
	_ = strs
}

func jwtHit(call callsite.Call, method string, strs map[string]string) jsHit {
	hit := jsHit{operation: jwtMethods[method], primitive: "signature", confidence: "high", signal: "jwt:" + method, library: "jsonwebtoken"}
	alg := callsite.NamedLiteral(call.RawArgs, "algorithm", "alg")
	if alg == "" {
		if arg, ok := call.ArgLiteral("algorithm", -1); ok {
			alg, _ = callsite.ResolveArg(arg, strs)
		}
	}
	if alg == "" && method != "decode" {
		hit.name, hit.primitive, hit.unknown = call.Callee, "unknown", true
		return hit
	}
	if alg == "" {
		hit.name, hit.param, hit.primitive = "JWT", "", "signature"
		hit.confidence = "low"
		return hit
	}
	r := callsite.ReadAlgorithm(alg)
	hit.name, hit.param = r.Name, r.ParamSet
	return hit
}

func joseHit(call callsite.Call, method, op string, strs map[string]string, src string) jsHit {
	hit := jsHit{operation: op, primitive: "signature", confidence: "high", signal: "jose:" + method, library: "jose"}
	alg := callsite.NamedLiteral(call.RawArgs, "alg", "algorithm")
	if alg == "" {
		// Header is often set on the next call: setProtectedHeader({ alg: "RS256" }).
		alg = callsite.NamedLiteral(src, "alg", "algorithm")
	}
	if alg == "" {
		hit.name, hit.primitive, hit.unknown = "jose."+method, "unknown", true
		return hit
	}
	r := callsite.ReadAlgorithm(alg)
	hit.name, hit.param = r.Name, r.ParamSet
	_ = strs
	return hit
}

func subtleHit(call callsite.Call, method string, strs map[string]string) jsHit {
	hit := jsHit{operation: method, primitive: "unknown", confidence: "medium", signal: "api:crypto.subtle." + method, library: "WebCrypto"}
	alg := callsite.NamedLiteral(call.RawArgs, "name", "hash")
	if alg == "" {
		if arg, ok := call.ArgLiteral("", 0); ok {
			if lit, yes := callsite.ResolveArg(arg, strs); yes {
				alg = lit
			} else if arg.Name != "" {
				alg = callsite.NamedLiteral(arg.Raw, "name")
			}
		}
	}
	if alg == "" {
		hit.name, hit.unknown = call.Callee, true
		return hit
	}
	r := callsite.ReadAlgorithm(alg)
	hit.name, hit.param, hit.primitive, hit.confidence = r.Name, r.ParamSet, r.Primitive, "high"
	if c := callsite.ReadCurve(callsite.NamedLiteral(call.RawArgs, "namedCurve")); c != "" {
		hit.param = c
	}
	return hit
}

func numberField(raw, key string) string {
	lower := strings.ToLower(raw)
	k := strings.ToLower(key)
	p := strings.Index(lower, k)
	if p < 0 {
		return ""
	}
	rest := strings.TrimSpace(raw[p+len(key):])
	if !strings.HasPrefix(rest, ":") && !strings.HasPrefix(rest, "=") {
		return ""
	}
	rest = strings.TrimSpace(rest[1:])
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	return rest[:i]
}

func stringField(raw, key string) string {
	return callsite.NamedLiteral(raw, key)
}

var _ discovery.Detector = (*Detector)(nil)
