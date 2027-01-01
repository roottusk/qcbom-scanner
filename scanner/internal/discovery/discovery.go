// Package discovery defines multi-surface detector hooks and scan orchestration.
//
// Surfaces (architecture): source, lockfile, image, binary.
// Active detectors cover Python, Java, TypeScript/JavaScript, Go, and C# source
// (plus ecosystem lockfiles). Image and binary stay as unsupported stub hooks.
package discovery

import (
	"fmt"
	"path/filepath"
	"sort"

	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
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

// CoverageDetector is an optional extension for detectors that report file-level
// scan coverage alongside evidence.
type CoverageDetector interface {
	Detector
	ScanWithCoverage(root string) ([]Evidence, walk.FileCoverage, error)
}

// StubDetector identifies a placeholder surface hook that does not execute a
// real scan. Its surface is reported as unsupported rather than enabled.
type StubDetector interface {
	Detector
	StubReason() string
}

// UnsupportedSurface names a surface that did not run and explains why.
type UnsupportedSurface struct {
	Surface string
	Reason  string
}

// CoverageEntry records one repo-relative path that was skipped, unreadable,
// or unsupported during a scan.
type CoverageEntry struct {
	Path   string
	Kind   string // file | dir | symlink | other
	Reason string
}

// TruncatedFile records a scanned file capped at walk.MaxFileBytes.
type TruncatedFile struct {
	Path       string
	SizeBytes  int64
	LimitBytes int64
	Reason     string
}

// CoverageSummary holds aggregate counts of scan coverage buckets.
type CoverageSummary struct {
	ScannedFiles     int
	Skipped          int
	TruncatedFiles   int
	Unreadable       int
	UnsupportedFiles int
}

// Coverage describes what a scan examined and what it omitted.
type Coverage struct {
	MaxFileBytes     int64
	Completeness     string // complete | incomplete
	Summary          CoverageSummary
	ScannedFiles     []string
	Skipped          []CoverageEntry
	TruncatedFiles   []TruncatedFile
	Unreadable       []CoverageEntry
	UnsupportedFiles []CoverageEntry
}

// ScanResult holds merged evidence, active vs unsupported surfaces, and
// explicit file-level scan coverage.
type ScanResult struct {
	Evidence            []Evidence
	SurfacesEnabled     []string
	SurfacesUnsupported []UnsupportedSurface
	Coverage            Coverage
}

// Run executes detectors against root and merges evidence.
// Empty detector results are fine; errors from one detector abort the scan.
func Run(root string, detectors []Detector) ([]Evidence, error) {
	res, err := RunWithCoverage(root, detectors)
	if err != nil {
		return nil, err
	}
	return res.Evidence, nil
}

// RunWithCoverage executes active detectors against root, records stub surfaces
// as unsupported, and inventories the scanned tree so omissions are explicit.
func RunWithCoverage(root string, detectors []Detector) (ScanResult, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return ScanResult{}, err
	}

	enabledSet := map[Surface]struct{}{}
	unsupportedBySurface := map[Surface]string{}
	activeDetectors := make([]Detector, 0, len(detectors))

	for _, d := range detectors {
		if stub, isStub := d.(StubDetector); isStub {
			if _, ok := unsupportedBySurface[d.Surface()]; !ok {
				reason := stub.StubReason()
				if reason == "" {
					reason = "surface is not implemented yet"
				}
				unsupportedBySurface[d.Surface()] = reason
			}
			continue
		}
		enabledSet[d.Surface()] = struct{}{}
		activeDetectors = append(activeDetectors, d)
	}
	for s := range enabledSet {
		delete(unsupportedBySurface, s)
	}

	var all []Evidence
	scannedSet := map[string]struct{}{}
	skippedMap := map[string]CoverageEntry{}
	truncatedMap := map[string]TruncatedFile{}
	unreadableMap := map[string]CoverageEntry{}
	claimed := map[string]struct{}{}

	for _, d := range activeDetectors {
		var ev []Evidence
		var fc walk.FileCoverage
		if cd, ok := d.(CoverageDetector); ok {
			ev, fc, err = cd.ScanWithCoverage(abs)
		} else {
			ev, err = d.Scan(abs)
		}
		if err != nil {
			return ScanResult{}, fmt.Errorf("detector %s: %w", d.ID(), err)
		}
		all = append(all, ev...)

		for _, p := range fc.Scanned {
			scannedSet[p] = struct{}{}
			claimed[p] = struct{}{}
		}
		for _, e := range fc.Skipped {
			key := e.Path + "\x00" + e.Kind
			if _, ok := skippedMap[key]; !ok {
				skippedMap[key] = CoverageEntry{Path: e.Path, Kind: e.Kind, Reason: e.Reason}
			}
			claimed[e.Path] = struct{}{}
		}
		for _, t := range fc.Truncated {
			if _, ok := truncatedMap[t.Path]; !ok {
				truncatedMap[t.Path] = TruncatedFile{
					Path:       t.Path,
					SizeBytes:  t.SizeBytes,
					LimitBytes: t.LimitBytes,
					Reason:     t.Reason,
				}
			}
			claimed[t.Path] = struct{}{}
		}
		for _, u := range fc.Unreadable {
			key := u.Path + "\x00" + u.Kind
			if _, ok := unreadableMap[key]; !ok {
				unreadableMap[key] = CoverageEntry{Path: u.Path, Kind: u.Kind, Reason: u.Reason}
			}
			claimed[u.Path] = struct{}{}
		}
	}

	inv, err := walk.Inventory(abs)
	if err != nil {
		return ScanResult{}, fmt.Errorf("inventory %s: %w", abs, err)
	}
	for _, s := range inv.Skipped {
		key := s.Path + "\x00" + s.Kind
		if _, ok := skippedMap[key]; !ok {
			skippedMap[key] = CoverageEntry{Path: s.Path, Kind: s.Kind, Reason: s.Reason}
		}
	}
	for _, u := range inv.Unreadable {
		key := u.Path + "\x00" + u.Kind
		if _, ok := unreadableMap[key]; !ok {
			unreadableMap[key] = CoverageEntry{Path: u.Path, Kind: u.Kind, Reason: u.Reason}
		}
	}

	unsupportedMap := map[string]CoverageEntry{}
	for _, f := range inv.RegularFiles {
		if _, ok := claimed[f.Rel]; ok {
			continue
		}
		if readErr := walk.CheckReadable(f.Abs); readErr != nil {
			key := f.Rel + "\x00file"
			if _, ok := unreadableMap[key]; !ok {
				unreadableMap[key] = CoverageEntry{
					Path:   f.Rel,
					Kind:   "file",
					Reason: walk.FormatReadError(readErr),
				}
			}
			continue
		}
		unsupportedMap[f.Rel] = CoverageEntry{
			Path:   f.Rel,
			Kind:   "file",
			Reason: walk.FormatUnsupportedReason(f.Ext),
		}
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

	surfacesEnabled := sortedSurfaces(enabledSet)
	surfacesUnsupported := sortedUnsupportedSurfaces(unsupportedBySurface)

	scanned := make([]string, 0, len(scannedSet))
	for p := range scannedSet {
		scanned = append(scanned, p)
	}
	sort.Strings(scanned)

	skipped := sortedEntries(skippedMap)
	truncated := sortedTruncated(truncatedMap)
	unreadable := sortedEntries(unreadableMap)
	unsupported := sortedEntries(unsupportedMap)

	completeness := "complete"
	if len(surfacesUnsupported) > 0 || len(skipped) > 0 || len(truncated) > 0 || len(unreadable) > 0 || len(unsupported) > 0 {
		completeness = "incomplete"
	}

	cov := Coverage{
		MaxFileBytes: walk.MaxFileBytes,
		Completeness: completeness,
		Summary: CoverageSummary{
			ScannedFiles:     len(scanned),
			Skipped:          len(skipped),
			TruncatedFiles:   len(truncated),
			Unreadable:       len(unreadable),
			UnsupportedFiles: len(unsupported),
		},
		ScannedFiles:     scanned,
		Skipped:          skipped,
		TruncatedFiles:   truncated,
		Unreadable:       unreadable,
		UnsupportedFiles: unsupported,
	}

	return ScanResult{
		Evidence:            all,
		SurfacesEnabled:     surfacesEnabled,
		SurfacesUnsupported: surfacesUnsupported,
		Coverage:            cov,
	}, nil
}

func surfaceRank(s Surface) int {
	switch s {
	case SurfaceSource:
		return 0
	case SurfaceLockfile:
		return 1
	case SurfaceImage:
		return 2
	case SurfaceBinary:
		return 3
	default:
		return 4
	}
}

func sortedSurfaces(in map[Surface]struct{}) []string {
	list := make([]Surface, 0, len(in))
	for s := range in {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		ri, rj := surfaceRank(list[i]), surfaceRank(list[j])
		if ri != rj {
			return ri < rj
		}
		return string(list[i]) < string(list[j])
	})
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = string(s)
	}
	return out
}

func sortedUnsupportedSurfaces(in map[Surface]string) []UnsupportedSurface {
	list := make([]Surface, 0, len(in))
	for s := range in {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		ri, rj := surfaceRank(list[i]), surfaceRank(list[j])
		if ri != rj {
			return ri < rj
		}
		return string(list[i]) < string(list[j])
	})
	out := make([]UnsupportedSurface, 0, len(list))
	for _, s := range list {
		out = append(out, UnsupportedSurface{Surface: string(s), Reason: in[s]})
	}
	return out
}

func sortedEntries(in map[string]CoverageEntry) []CoverageEntry {
	out := make([]CoverageEntry, 0, len(in))
	for _, e := range in {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

func sortedTruncated(in map[string]TruncatedFile) []TruncatedFile {
	out := make([]TruncatedFile, 0, len(in))
	for _, t := range in {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out
}

// stubEmpty is an image/binary placeholder that returns no evidence.
type stubEmpty struct {
	id      string
	surface Surface
	reason  string
}

func (s stubEmpty) ID() string         { return s.id }
func (s stubEmpty) Surface() Surface   { return s.surface }
func (s stubEmpty) StubReason() string { return s.reason }
func (s stubEmpty) Scan(root string) ([]Evidence, error) {
	_ = root
	return nil, nil
}

// ImageStub returns the OCI image surface extension point (unsupported stub).
func ImageStub() Detector {
	return stubEmpty{
		id:      "image.oci",
		surface: SurfaceImage,
		reason:  "container image scanning is not implemented yet",
	}
}

// BinaryStub returns the binary surface extension point (unsupported stub).
func BinaryStub() Detector {
	return stubEmpty{
		id:      "binary.generic",
		surface: SurfaceBinary,
		reason:  "binary scanning is not implemented yet",
	}
}

// DefaultHooks lists surface slots for documentation/tests.
// Prefer detect.All() for a real scan.
func DefaultHooks() []Detector {
	return []Detector{
		stubEmpty{id: "source.python", surface: SurfaceSource, reason: "placeholder hook"},
		stubEmpty{id: "source.java", surface: SurfaceSource, reason: "placeholder hook"},
		stubEmpty{id: "source.typescript", surface: SurfaceSource, reason: "placeholder hook"},
		stubEmpty{id: "lockfile.multi", surface: SurfaceLockfile, reason: "placeholder hook"},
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
