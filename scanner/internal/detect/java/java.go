// Package java implements static crypto discovery for Java source (JCA and Bouncy Castle).
//
// getInstance and similar calls are read across lines. The algorithm comes
// from a string literal, or from a local name assigned a string literal.
// A crypto API whose algorithm is not visible becomes an unclassified row.
package java

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/callsite"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
)

const detectorID = "source.java"

// Detector scans Java source for JCA and Bouncy Castle calls.
type Detector struct{}

// New returns a Java source detector.
func New() *Detector { return &Detector{} }

func (d *Detector) ID() string                 { return detectorID }
func (d *Detector) Surface() discovery.Surface { return discovery.SurfaceSource }

type api struct {
	owner     string
	method    string
	operation string
	primitive string
	library   string
	needsAlg  bool
}

var apis = []api{
	{owner: "Cipher", method: "getInstance", operation: "cipher", primitive: "symmetric", library: "JCA", needsAlg: true},
	{owner: "KeyPairGenerator", method: "getInstance", operation: "generate-key", primitive: "key_generation", library: "JCA", needsAlg: true},
	{owner: "KeyGenerator", method: "getInstance", operation: "generate-key", primitive: "key_generation", library: "JCA", needsAlg: true},
	{owner: "KeyAgreement", method: "getInstance", operation: "key-agreement", primitive: "key_exchange", library: "JCA", needsAlg: true},
	{owner: "KeyFactory", method: "getInstance", operation: "parse-key", primitive: "public_key", library: "JCA", needsAlg: true},
	{owner: "SecretKeyFactory", method: "getInstance", operation: "kdf", primitive: "kdf", library: "JCA", needsAlg: true},
	{owner: "MessageDigest", method: "getInstance", operation: "hash", primitive: "hash", library: "JCA", needsAlg: true},
	{owner: "Mac", method: "getInstance", operation: "mac", primitive: "mac", library: "JCA", needsAlg: true},
	{owner: "Signature", method: "getInstance", operation: "sign", primitive: "signature", library: "JCA", needsAlg: true},
	{owner: "AlgorithmParameterGenerator", method: "getInstance", operation: "generate-parameters", primitive: "public_key", library: "JCA", needsAlg: true},
	{owner: "SSLContext", method: "getInstance", operation: "protocol", primitive: "protocol", library: "JCA", needsAlg: true},
	{owner: "KeyPairGenerator", method: "initialize", operation: "generate-key", primitive: "key_generation", library: "JCA"},
	{owner: "KeyGenerator", method: "init", operation: "generate-key", primitive: "key_generation", library: "JCA"},
	{owner: "Signature", method: "sign", operation: "sign", primitive: "signature", library: "JCA"},
	{owner: "Signature", method: "verify", operation: "verify", primitive: "signature", library: "JCA"},
	{owner: "Cipher", method: "doFinal", operation: "cipher", primitive: "symmetric", library: "JCA"},
	{owner: "KeyAgreement", method: "generateSecret", operation: "key-agreement", primitive: "key_exchange", library: "JCA"},
}

// Bouncy Castle types that name the algorithm in the type itself.
var bcTypes = map[string]callsite.Reading{
	"SHA256Digest":     {Name: "SHA-256", ParamSet: "SHA-256", Primitive: "hash", OK: true},
	"SHA384Digest":     {Name: "SHA-384", ParamSet: "SHA-384", Primitive: "hash", OK: true},
	"SHA512Digest":     {Name: "SHA-512", ParamSet: "SHA-512", Primitive: "hash", OK: true},
	"SHA1Digest":       {Name: "SHA-1", ParamSet: "SHA-1", Primitive: "hash", OK: true},
	"MD5Digest":        {Name: "MD5", ParamSet: "MD5", Primitive: "hash", OK: true},
	"SHA3Digest":       {Name: "SHA3-256", ParamSet: "SHA3", Primitive: "hash", OK: true},
	"AESEngine":        {Name: "AES", ParamSet: "AES", Primitive: "symmetric", OK: true},
	"AESFastEngine":    {Name: "AES", ParamSet: "AES", Primitive: "symmetric", OK: true},
	"GCMBlockCipher":   {Name: "AES-GCM", ParamSet: "AES-GCM", Primitive: "symmetric", OK: true},
	"ChaCha20Poly1305": {Name: "ChaCha20-Poly1305", ParamSet: "ChaCha20-Poly1305", Primitive: "symmetric", OK: true},
	"RSAEngine":        {Name: "RSA", ParamSet: "RSA", Primitive: "public_key", OK: true},
	"RSABlindedEngine": {Name: "RSA", ParamSet: "RSA", Primitive: "public_key", OK: true},
	"X25519Agreement":  {Name: "X25519", ParamSet: "X25519", Primitive: "key_exchange", OK: true},
	"Ed25519Signer":    {Name: "Ed25519", ParamSet: "Ed25519", Primitive: "signature", OK: true},
	"ECDSASigner":      {Name: "ECDSA", ParamSet: "ECDSA", Primitive: "signature", OK: true},
}

// Scan walks .java files under root and emits evidence.
func (d *Detector) Scan(root string) ([]discovery.Evidence, error) {
	ev, _, err := d.ScanWithCoverage(root)
	return ev, err
}

// ScanWithCoverage walks .java files under root and emits evidence plus file coverage.
func (d *Detector) ScanWithCoverage(root string) ([]discovery.Evidence, walk.FileCoverage, error) {
	files, cov, err := callsite.ReadSourcesWithCoverage(root, callsite.LangJava, []string{".java"}, nil)
	if err != nil {
		return nil, walk.FileCoverage{}, err
	}
	repo := filepath.Base(root)
	var out []discovery.Evidence
	seq := 0
	for _, f := range files {
		strs := callsite.StringBindings(f.Parse.Bindings)
		callsByVar := callsite.CallBindings(f.Parse.Bindings)
		algByVar := map[string]callsite.Reading{}
		ownerByVar := map[string]string{}
		for name, callee := range callsByVar {
			ownerByVar[name] = callsite.LastSegment(callsite.Receiver(callee))
			if ownerByVar[name] == "" {
				ownerByVar[name] = callsite.LastSegment(callee)
			}
		}

		for _, call := range f.Parse.Calls {
			if hit, ok := matchBC(call); ok {
				seq++
				out = append(out, javaEvidence(repo, f.Rel, seq, call, hit, false))
				continue
			}
			owner, method := javaOwnerMethod(call.Callee, ownerByVar)
			spec, ok := lookupAPI(owner, method)
			if !ok {
				continue
			}
			hit := javaHit{operation: spec.operation, primitive: spec.primitive, library: spec.library, signal: "jca:" + spec.owner + "." + spec.method, confidence: "high"}

			if spec.needsAlg {
				arg, has := call.ArgLiteral("", 0)
				lit, visible := "", false
				if has {
					lit, visible = callsite.ResolveArg(arg, strs)
				}
				if !visible || lit == "" {
					hit.name = spec.owner + "." + spec.method
					hit.primitive = "unknown"
					hit.unknown = true
					hit.confidence = "medium"
				} else {
					r := callsite.ReadAlgorithm(lit)
					hit.name, hit.param, hit.primitive = r.Name, r.ParamSet, r.Primitive
					if spec.primitive == "protocol" {
						hit.name, hit.primitive = "TLS", "protocol"
						hit.param = lit
					}
					if spec.owner == "KeyPairGenerator" && (r.Name == "ECDSA" || strings.EqualFold(lit, "EC")) {
						hit.name = "ECDSA"
					}
					// Remember algorithm for later initialize / sign on the assigned variable.
					if v := assignedName(f.Parse.Bindings, call); v != "" {
						algByVar[v] = r
						ownerByVar[v] = spec.owner
					}
				}
			} else {
				// Operation on a receiver: use the algorithm bound at getInstance.
				recv := callsite.Receiver(call.Callee)
				r, bound := algByVar[recv]
				if !bound {
					if lit, ok := strs[recv]; ok {
						r = callsite.ReadAlgorithm(lit)
						bound = true
					}
				}
				if method == "initialize" || method == "init" {
					if arg, ok := call.ArgLiteral("", 0); ok && arg.IsNumber {
						family := "RSA"
						if bound && r.Name != "" {
							family = r.Name
							hit.name = r.Name
						} else {
							hit.name = family
						}
						hit.param = javaKeyParam(family, arg.Literal)
						hit.primitive = "key_generation"
					} else if bound {
						hit.name, hit.param = r.Name, r.ParamSet
					} else {
						hit.name = spec.owner + "." + method
						hit.primitive = "unknown"
						hit.unknown = true
					}
				} else if bound {
					hit.name, hit.param, hit.primitive = r.Name, r.ParamSet, spec.primitive
				} else {
					hit.name = spec.owner + "." + method
					hit.primitive = "unknown"
					hit.unknown = true
					hit.confidence = "medium"
				}
			}
			seq++
			out = append(out, javaEvidence(repo, f.Rel, seq, call, hit, hit.unknown))
		}
	}
	return out, cov, nil
}

type javaHit struct {
	name, primitive, param, confidence, signal, operation, library string
	unknown                                                        bool
}

func javaEvidence(repo, rel string, seq int, call callsite.Call, hit javaHit, unknown bool) discovery.Evidence {
	lineNo := call.StartLine
	end := call.EndLine
	signals := map[string]string{
		"match": hit.signal, "api": call.Callee, "operation": hit.operation, "library": hit.library,
	}
	if unknown {
		signals["algorithm"] = "not-visible"
	}
	return discovery.Evidence{
		ID: fmt.Sprintf("java_%d", seq), Repo: repo, Surface: discovery.SurfaceSource,
		Location:   discovery.Location{Path: rel, StartLine: &lineNo, EndLine: &end, Snippet: call.Snippet},
		DetectorID: detectorID, Confidence: hit.confidence, CryptoName: hit.name,
		Primitive: hit.primitive, ParamSet: hit.param, RawSignals: signals,
	}
}

func javaOwnerMethod(callee string, ownerByVar map[string]string) (string, string) {
	method := callsite.LastSegment(callee)
	recv := callsite.Receiver(callee)
	owner := callsite.LastSegment(recv)
	if mapped, ok := ownerByVar[recv]; ok && mapped != "" {
		owner = mapped
	}
	if mapped, ok := ownerByVar[owner]; ok && mapped != "" {
		owner = mapped
	}
	return owner, method
}

func lookupAPI(owner, method string) (api, bool) {
	for _, a := range apis {
		if strings.EqualFold(a.owner, owner) && a.method == method {
			return a, true
		}
	}
	return api{}, false
}

func javaKeyParam(family, bits string) string {
	if family == "ECDSA" || family == "ECDH" || family == "EC" {
		switch bits {
		case "256":
			return "P-256"
		case "384":
			return "P-384"
		case "521":
			return "P-521"
		}
	}
	return callsite.KeyBits(family, bits)
}

func assignedName(bindings []callsite.Binding, call callsite.Call) string {
	for _, b := range bindings {
		if b.Line == call.StartLine && (b.Call == call.Callee || callsite.LastSegment(b.Call) == callsite.LastSegment(call.Callee)) {
			return b.Name
		}
	}
	return ""
}

func matchBC(call callsite.Call) (javaHit, bool) {
	typ := callsite.LastSegment(call.Callee)
	if r, ok := bcTypes[typ]; ok {
		return javaHit{name: r.Name, primitive: r.Primitive, param: r.ParamSet, confidence: "high", signal: "bc:" + typ, operation: "construct", library: "BouncyCastle"}, true
	}
	return javaHit{}, false
}

var _ discovery.Detector = (*Detector)(nil)
