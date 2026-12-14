// Package discovery defines multi-surface detector hooks and scan orchestration.
//
// Surfaces (architecture): source, lockfile, image, binary.
// MVP detectors cover Python, Java, TypeScript/JavaScript, Go, and C# source
// (plus ecosystem lockfiles). Image/binary stay as extension points for now.
package discovery

import (
	"fmt"
	"path/filepath"
	"sort"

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
type Detector interface {
	ID() string
	Surface() Surface
	Scan(root string) ([]Evidence, error)
}

// Run executes detectors against root and merges evidence.
// Empty detector results are fine; errors from one detector abort the scan.
func Run(root string, detectors []Detector) ([]Evidence, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	var all []Evidence
	for _, d := range detectors {
		ev, err := d.Scan(abs)
		if err != nil {
			return nil, fmt.Errorf("detector %s: %w", d.ID(), err)
		}
		all = append(all, ev...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Location.Path != all[j].Location.Path {
			return all[i].Location.Path < all[j].Location.Path
		}
		li, lj := 0, 0
		if all[i].Location.StartLine != nil {
			li = *all[i].Location.StartLine
		}
		if all[j].Location.StartLine != nil {
			lj = *all[j].Location.StartLine
		}
		if li != lj {
			return li < lj
		}
		return all[i].ID < all[j].ID
	})
	return all, nil
}

// stubEmpty is an image/binary placeholder that returns no evidence.
type stubEmpty struct {
	id      string
	surface Surface
}

func (s stubEmpty) ID() string       { return s.id }
func (s stubEmpty) Surface() Surface { return s.surface }
func (s stubEmpty) Scan(root string) ([]Evidence, error) {
	_ = root
	return nil, nil
}

// ImageStub returns the OCI image surface extension point (no-op for MVP).
func ImageStub() Detector {
	return stubEmpty{id: "image.oci", surface: SurfaceImage}
}

// BinaryStub returns the binary surface extension point (no-op for MVP).
func BinaryStub() Detector {
	return stubEmpty{id: "binary.generic", surface: SurfaceBinary}
}

// DefaultHooks lists surface slots for documentation/tests.
// Prefer detect.All() for a real scan.
func DefaultHooks() []Detector {
	return []Detector{
		stubEmpty{id: "source.python", surface: SurfaceSource},
		stubEmpty{id: "source.java", surface: SurfaceSource},
		stubEmpty{id: "source.typescript", surface: SurfaceSource},
		stubEmpty{id: "lockfile.multi", surface: SurfaceLockfile},
		ImageStub(),
		BinaryStub(),
	}
}

// StubScan kept for backward-compatible unit tests; prefer Run + detect.All.
// Deprecated: returns illustrative hard-coded evidence (not path-aware).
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
