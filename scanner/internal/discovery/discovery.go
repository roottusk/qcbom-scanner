// Package discovery defines multi-surface detector hooks and a stub scanner.
//
// Surfaces (architecture): source, lockfile, image, binary.
// MVP detectors will cover Python, Java, and TypeScript/JavaScript source
// (plus ecosystem lockfiles). Image/binary stay as extension points for now.
package discovery

import (
	"fmt"
	"path/filepath"

	"github.com/roottusk/qcbom-scanner/scanner/internal/rules"
)

// Surface is where crypto evidence was found.
type Surface string

const (
	SurfaceSource   Surface = "source"
	SurfaceLockfile Surface = "lockfile"
	SurfaceImage    Surface = "image"
	SurfaceBinary   Surface = "binary"
)

// Location is a best-effort locus for a finding (file/line when available).
type Location struct {
	Path       string `json:"path"`
	StartLine  *int   `json:"start_line,omitempty"`
	EndLine    *int   `json:"end_line,omitempty"`
	ImageRef   string `json:"image_ref,omitempty"`
	Layer      string `json:"layer,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	Offset     *int64 `json:"offset,omitempty"`
	Snippet    string `json:"snippet,omitempty"`
}

// Evidence is a detector *fact* (not a policy judgment).
type Evidence struct {
	ID         string
	Repo       string
	Surface    Surface
	Location   Location
	DetectorID string
	Confidence string // high | medium | low | stub
	CryptoName string
	Primitive  string // signature | key_exchange | hash | symmetric | ...
	ParamSet   string
	RawSignals map[string]string
}

// ToFact maps discovery evidence into the rules engine input.
func (e Evidence) ToFact() rules.Fact {
	return rules.Fact{
		CryptoName: e.CryptoName,
		Primitive:  e.Primitive,
		ParamSet:   e.ParamSet,
		Surface:    string(e.Surface),
		Signals:    e.RawSignals,
	}
}

// Detector is the plugin hook for a surface × ecosystem pair.
// Real implementations (Python/Java/TS·JS) will replace StubScan later.
type Detector interface {
	ID() string
	Surface() Surface
	Scan(root string) ([]Evidence, error)
}

// StubScan returns illustrative evidence so CLI/UI wiring can be exercised
// before real detectors land. It does not parse source.
func StubScan(root string) ([]Evidence, error) {
	repo := filepath.Base(root)
	line42 := 42
	line18 := 18
	line7 := 7

	return []Evidence{
		{
			ID:         "ev_stub_jwt_rs256",
			Repo:       repo,
			Surface:    SurfaceSource,
			Location:   Location{Path: "src/auth/jwt.ts", StartLine: &line42, Snippet: "sign(payload, key, { algorithm: 'RS256' })"},
			DetectorID: "stub.source.ts",
			Confidence: "stub",
			CryptoName: "RS256",
			Primitive:  "signature",
			ParamSet:   "RSA-2048",
			RawSignals: map[string]string{"api": "jsonwebtoken.sign", "alg": "RS256"},
		},
		{
			ID:         "ev_stub_ecdsa",
			Repo:       repo,
			Surface:    SurfaceSource,
			Location:   Location{Path: "pkg/tls/certs.py", StartLine: &line18, Snippet: "ec.generate_private_key(ec.SECP256R1())"},
			DetectorID: "stub.source.python",
			Confidence: "stub",
			CryptoName: "ECDSA",
			Primitive:  "signature",
			ParamSet:   "P-256",
			RawSignals: map[string]string{"api": "cryptography.hazmat.primitives.asymmetric.ec"},
		},
		{
			ID:         "ev_stub_mlkem",
			Repo:       repo,
			Surface:    SurfaceSource,
			Location:   Location{Path: "com/example/KEM.java", StartLine: &line7, Snippet: "KeyGenerator.getInstance(\"ML-KEM-768\")"},
			DetectorID: "stub.source.java",
			Confidence: "stub",
			CryptoName: "ML-KEM",
			Primitive:  "key_exchange",
			ParamSet:   "ML-KEM-768",
			RawSignals: map[string]string{"api": "JCA", "alg": "ML-KEM-768"},
		},
	}, nil
}

// Ensure stub detectors satisfy the interface for future registration.
var _ Detector = stubDetector{}

type stubDetector struct {
	id      string
	surface Surface
}

func (s stubDetector) ID() string       { return s.id }
func (s stubDetector) Surface() Surface { return s.surface }
func (s stubDetector) Scan(root string) ([]Evidence, error) {
	_ = root
	return nil, fmt.Errorf("detector %s not implemented (scaffold hook)", s.id)
}

// DefaultHooks lists intended MVP + extension detector slots.
func DefaultHooks() []Detector {
	return []Detector{
		stubDetector{id: "source.python", surface: SurfaceSource},
		stubDetector{id: "source.java", surface: SurfaceSource},
		stubDetector{id: "source.typescript", surface: SurfaceSource},
		stubDetector{id: "lockfile.npm", surface: SurfaceLockfile},
		stubDetector{id: "lockfile.pip", surface: SurfaceLockfile},
		stubDetector{id: "lockfile.maven", surface: SurfaceLockfile},
		stubDetector{id: "image.oci", surface: SurfaceImage},
		stubDetector{id: "binary.generic", surface: SurfaceBinary},
	}
}
