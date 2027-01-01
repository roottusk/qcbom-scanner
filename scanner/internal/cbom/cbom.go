// Package cbom emits a CycloneDX CBOM documenting crypto assets discovered
// by the scanner.
//
// CBOM = Cryptographic Bill of Materials — an inventory of crypto assets and
// how they are used, separate from a software SBOM (dependency inventory).
// Output is meant to be shared with other tools, so serial numbers are real
// UUIDs, notes live in metadata.properties, and file paths stay portable.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom/registry"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
)

const (
	// Spec17 is the default CycloneDX version written to cbom.json.
	Spec17 = "1.7"
	// Spec16 is the compatibility CBOM written to cbom-1.6.json.
	Spec16 = "1.6"
)

// Document is a CycloneDX CBOM.
type Document struct {
	BOMFormat    string        `json:"bomFormat"`
	SpecVersion  string        `json:"specVersion"`
	SerialNumber string        `json:"serialNumber"`
	Version      int           `json:"version"`
	Metadata     Metadata      `json:"metadata"`
	Components   []Component   `json:"components"`
	Dependencies []Dependency  `json:"dependencies,omitempty"`
	Compositions []Composition `json:"compositions,omitempty"`
}

// Composition documents BOM completeness per CycloneDX compositions.
type Composition struct {
	BOMRef     string   `json:"bom-ref,omitempty"`
	Aggregate  string   `json:"aggregate"`
	Assemblies []string `json:"assemblies,omitempty"`
}

// Metadata is CycloneDX metadata.
type Metadata struct {
	Timestamp  string         `json:"timestamp"`
	Tools      []Tool         `json:"tools,omitempty"`
	Component  *RootComponent `json:"component,omitempty"`
	Properties []Property     `json:"properties,omitempty"`
}

// Property is a CycloneDX name/value metadata or component property.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// Tool identifies the scanner that produced the BOM.
type Tool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// RootComponent is the scanned target.
type RootComponent struct {
	Type    string `json:"type"`
	BOMRef  string `json:"bom-ref,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Component is a crypto asset with CycloneDX cryptoProperties and optional
// cryptography-registry externalReferences.
type Component struct {
	Type               string              `json:"type"`
	BOMRef             string              `json:"bom-ref"`
	Name               string              `json:"name"`
	CryptoProperties   *CryptoProperties   `json:"cryptoProperties,omitempty"`
	Evidence           *Evidence           `json:"evidence,omitempty"`
	ExternalReferences []ExternalReference `json:"externalReferences,omitempty"`
	Properties         []Property          `json:"properties,omitempty"`
}

// Evidence records where a crypto asset was found.
type Evidence struct {
	Occurrences []Occurrence `json:"occurrences,omitempty"`
}

// Occurrence is one file (and optional line) for a crypto asset.
type Occurrence struct {
	Location string `json:"location"`
	Line     *int   `json:"line,omitempty"`
}

// ExternalReference links a component to supporting documentation (e.g. the
// CycloneDX cryptography registry).
type ExternalReference struct {
	Type    string `json:"type"`
	URL     string `json:"url"`
	Comment string `json:"comment,omitempty"`
}

// CryptoProperties mirrors the CycloneDX CBOM extension fields we fill.
type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
}

// AlgorithmProperties documents primitive / parameter / registry family.
// nistQuantumSecurityLevel belongs here, not on cryptoProperties.
type AlgorithmProperties struct {
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Primitive                string   `json:"primitive,omitempty"`
	AlgorithmFamily          string   `json:"algorithmFamily,omitempty"`
	Curve                    string   `json:"curve,omitempty"`
	EllipticCurve            string   `json:"ellipticCurve,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	ImplementationPlatform   string   `json:"implementationPlatform,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

// Dependency is a provides/uses placeholder edge.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Options configure one CBOM export.
type Options struct {
	// TargetName is the portable scanned-target name (repo basename or owner/name).
	TargetName string
	// TargetVersion is an optional commit identifier.
	TargetVersion string
	// ScanRoot is used only to turn absolute finding paths into relative ones.
	// It is never written into the CBOM.
	ScanRoot            string
	ScannerVersion      string
	SpecVersion         string
	Notes               []string
	SurfacesEnabled     []string
	SurfacesUnsupported []report.UnsupportedSurface
	Coverage            *report.Coverage
}

// Placeholder builds a CycloneDX 1.7 CBOM from findings. Prefer Build when
// the caller can supply a portable target name.
func Placeholder(targetPath, scannerVersion string, findings []report.Finding) Document {
	return Build(Options{
		TargetName:     portableTargetName(targetPath),
		ScanRoot:       targetPath,
		ScannerVersion: scannerVersion,
		SpecVersion:    Spec17,
	}, findings)
}

// Build constructs a CBOM for the requested CycloneDX spec version.
func Build(opts Options, findings []report.Finding) Document {
	spec := opts.SpecVersion
	if spec == "" {
		spec = Spec17
	}
	name := strings.TrimSpace(opts.TargetName)
	if name == "" {
		name = "unknown"
	}

	type grouped struct {
		comp      Component
		functions map[string]struct{}
		occSeen   map[string]struct{}
	}
	order := make([]string, 0)
	groups := make(map[string]*grouped)
	var unmapped []string

	for _, f := range findings {
		prim := cyclonePrimitive(f.Crypto.Name, f.Crypto.Primitive)
		param := strings.TrimSpace(f.Crypto.ParamSet)
		key := f.Crypto.Name + "\x00" + param + "\x00" + prim

		g, ok := groups[key]
		if !ok {
			family := ""
			if spec == Spec17 {
				family = algorithmFamily17(f.Crypto.Name)
			}
			algProps := &AlgorithmProperties{
				ParameterSetIdentifier: param,
				Primitive:              prim,
				AlgorithmFamily:        family,
				ExecutionEnvironment:   "other",
				ImplementationPlatform: "generic",
			}
			if spec == Spec16 {
				algProps.Curve = curveName(param)
			} else {
				algProps.EllipticCurve = ellipticCurve17(param)
			}
			if level := nistQuantumSecurityLevel(f.Crypto.Name, param); level != nil {
				algProps.NISTQuantumSecurityLevel = level
			}

			comp := Component{
				Type:   "cryptographic-asset",
				BOMRef: componentRef(f.Crypto.Name, param, prim),
				Name:   f.Crypto.Name,
				CryptoProperties: &CryptoProperties{
					AssetType:           "algorithm",
					AlgorithmProperties: algProps,
				},
			}
			if family != "" {
				if reg, ok := registry.Lookup(f.Crypto.Name); ok {
					comp.ExternalReferences = []ExternalReference{{
						Type:    "documentation",
						URL:     reg.RegistryURL,
						Comment: fmt.Sprintf("CycloneDX cryptography registry family: %s", family),
					}}
				} else if url := registry.ProvenanceInfo().RegistryURL; url != "" {
					comp.ExternalReferences = []ExternalReference{{
						Type:    "documentation",
						URL:     url,
						Comment: fmt.Sprintf("CycloneDX cryptography registry family: %s", family),
					}}
				}
			} else if spec == Spec17 {
				if _, ok := registry.Lookup(f.Crypto.Name); !ok {
					unmapped = append(unmapped, f.Crypto.Name)
				}
			} else if family16 := algorithmFamily17(f.Crypto.Name); family16 == "" {
				unmapped = append(unmapped, f.Crypto.Name)
			}

			g = &grouped{
				comp:      comp,
				functions: map[string]struct{}{},
				occSeen:   map[string]struct{}{},
			}
			groups[key] = g
			order = append(order, key)
		}

		for _, fn := range cryptoFunctionsFor(f.Crypto.Primitive, f.Crypto.Name) {
			g.functions[fn] = struct{}{}
		}
		if occ, ok := occurrenceFromFinding(f, opts.ScanRoot); ok {
			occKey := occ.Location + "\x00"
			if occ.Line != nil {
				occKey += fmt.Sprintf("%d", *occ.Line)
			}
			if _, seen := g.occSeen[occKey]; !seen {
				g.occSeen[occKey] = struct{}{}
				if g.comp.Evidence == nil {
					g.comp.Evidence = &Evidence{}
				}
				g.comp.Evidence.Occurrences = append(g.comp.Evidence.Occurrences, occ)
			}
		}
	}

	comps := make([]Component, 0, len(order))
	usedRefs := map[string]int{}
	for _, key := range order {
		g := groups[key]
		if len(g.functions) > 0 {
			fns := make([]string, 0, len(g.functions))
			for fn := range g.functions {
				fns = append(fns, fn)
			}
			sort.Strings(fns)
			g.comp.CryptoProperties.AlgorithmProperties.CryptoFunctions = fns
		}
		ref := g.comp.BOMRef
		if n := usedRefs[ref]; n > 0 {
			g.comp.BOMRef = fmt.Sprintf("%s-%d", ref, n+1)
		}
		usedRefs[ref]++
		comps = append(comps, g.comp)
	}

	notes := append([]string(nil), opts.Notes...)
	if len(notes) == 0 {
		notes = []string{
			"CycloneDX CBOM of cryptographic assets found by static scan.",
			"Classical public-key use is inventory and migration planning, not an urgent vulnerability claim.",
		}
	}
	if p := registry.ProvenanceInfo(); p.RegistryURL != "" {
		notes = append(notes, fmt.Sprintf("Registry mapping source: %s (defs updated %s).", p.RegistryURL, p.DefsLastUpdated))
	}
	if uniq := uniqueStrings(unmapped); len(uniq) > 0 {
		notes = append(notes, fmt.Sprintf("Unmapped local algorithm names (kept as-is): %v", uniq))
	}

	root := &RootComponent{
		Type:   "application",
		BOMRef: "target-" + sanitizeRef(name),
		Name:   name,
	}
	if v := strings.TrimSpace(opts.TargetVersion); v != "" {
		root.Version = v
	}

	var compositions []Composition
	if opts.Coverage != nil || len(opts.SurfacesUnsupported) > 0 {
		agg := compositionAggregate(opts.Coverage, opts.SurfacesUnsupported)
		compositions = []Composition{{
			BOMRef:     "composition-scan-coverage",
			Aggregate:  agg,
			Assemblies: []string{root.BOMRef},
		}}
		if note := coverageNote(agg, opts.Coverage, opts.SurfacesUnsupported); note != "" {
			notes = append(notes, note)
		}
	}

	props := make([]Property, 0, len(notes)+8)
	for _, n := range notes {
		props = append(props, Property{Name: "qcbom:note", Value: n})
	}
	if len(opts.SurfacesEnabled) > 0 {
		props = append(props, Property{
			Name:  "qcbom:surfaces:enabled",
			Value: strings.Join(opts.SurfacesEnabled, ","),
		})
	}
	if len(opts.SurfacesUnsupported) > 0 {
		names := make([]string, 0, len(opts.SurfacesUnsupported))
		for _, s := range opts.SurfacesUnsupported {
			names = append(names, s.Surface)
		}
		props = append(props, Property{
			Name:  "qcbom:surfaces:unsupported",
			Value: strings.Join(names, ","),
		})
	}
	if opts.Coverage != nil {
		agg := compositionAggregate(opts.Coverage, opts.SurfacesUnsupported)
		counts := coverageCounts(opts.Coverage)
		props = append(props,
			Property{Name: "qcbom:coverage:completeness", Value: agg},
			Property{Name: "qcbom:coverage:scanned_files", Value: strconv.Itoa(counts.ScannedFiles)},
			Property{Name: "qcbom:coverage:skipped", Value: strconv.Itoa(counts.Skipped)},
			Property{Name: "qcbom:coverage:truncated_files", Value: strconv.Itoa(counts.TruncatedFiles)},
			Property{Name: "qcbom:coverage:unreadable", Value: strconv.Itoa(counts.Unreadable)},
			Property{Name: "qcbom:coverage:unsupported_files", Value: strconv.Itoa(counts.UnsupportedFiles)},
		)
	}

	return Document{
		BOMFormat:    "CycloneDX",
		SpecVersion:  spec,
		SerialNumber: newSerialNumber(),
		Version:      1,
		Metadata: Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []Tool{{
				Vendor:  "qcbom-scanner",
				Name:    "qcbom",
				Version: opts.ScannerVersion,
			}},
			Component:  root,
			Properties: props,
		},
		Components:   comps,
		Compositions: compositions,
	}
}

func coverageCounts(cov *report.Coverage) report.CoverageSummary {
	if cov == nil {
		return report.CoverageSummary{}
	}
	s := cov.Summary
	if len(cov.ScannedFiles) > s.ScannedFiles {
		s.ScannedFiles = len(cov.ScannedFiles)
	}
	if len(cov.Skipped) > s.Skipped {
		s.Skipped = len(cov.Skipped)
	}
	if len(cov.TruncatedFiles) > s.TruncatedFiles {
		s.TruncatedFiles = len(cov.TruncatedFiles)
	}
	if len(cov.Unreadable) > s.Unreadable {
		s.Unreadable = len(cov.Unreadable)
	}
	if len(cov.UnsupportedFiles) > s.UnsupportedFiles {
		s.UnsupportedFiles = len(cov.UnsupportedFiles)
	}
	return s
}

func compositionAggregate(cov *report.Coverage, unsupported []report.UnsupportedSurface) string {
	if len(unsupported) > 0 {
		return "incomplete"
	}
	if cov == nil {
		return "unknown"
	}
	c := coverageCounts(cov)
	if c.Skipped > 0 || c.TruncatedFiles > 0 || c.Unreadable > 0 || c.UnsupportedFiles > 0 {
		return "incomplete"
	}
	return "complete"
}

func coverageNote(aggregate string, cov *report.Coverage, unsupported []report.UnsupportedSurface) string {
	if aggregate == "complete" {
		return "Scan coverage is complete across enabled surfaces (no skipped, truncated, unreadable, or unsupported files)."
	}
	var reasons []string
	if cov != nil {
		c := coverageCounts(cov)
		if c.Skipped > 0 {
			reasons = append(reasons, fmt.Sprintf("%d skipped", c.Skipped))
		}
		if c.TruncatedFiles > 0 {
			reasons = append(reasons, fmt.Sprintf("%d truncated (>2 MiB)", c.TruncatedFiles))
		}
		if c.Unreadable > 0 {
			reasons = append(reasons, fmt.Sprintf("%d unreadable", c.Unreadable))
		}
		if c.UnsupportedFiles > 0 {
			label := "unsupported files"
			if c.UnsupportedFiles == 1 {
				label = "unsupported file"
			}
			reasons = append(reasons, fmt.Sprintf("%d %s", c.UnsupportedFiles, label))
		}
	}
	if len(unsupported) > 0 {
		names := make([]string, 0, len(unsupported))
		for _, s := range unsupported {
			names = append(names, s.Surface)
		}
		reasons = append(reasons, "unsupported surfaces: "+strings.Join(names, ", "))
	}
	if len(reasons) == 0 {
		return "Scan coverage completeness is " + aggregate + "."
	}
	return "Scan coverage is incomplete (" + strings.Join(reasons, "; ") + ")."
}

// WriteJSON writes a pretty-printed CBOM document.
func WriteJSON(path string, doc Document) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

// WriteFiles writes CycloneDX 1.7 to cbom.json and 1.6 to cbom-1.6.json.
func WriteFiles(outDir string, opts Options, findings []report.Finding) (path17, path16 string, err error) {
	opts17 := opts
	opts17.SpecVersion = Spec17
	opts16 := opts
	opts16.SpecVersion = Spec16
	path17 = filepath.Join(outDir, "cbom.json")
	path16 = filepath.Join(outDir, "cbom-1.6.json")
	if err := WriteJSON(path17, Build(opts17, findings)); err != nil {
		return "", "", err
	}
	if err := WriteJSON(path16, Build(opts16, findings)); err != nil {
		return "", "", err
	}
	return path17, path16, nil
}

func occurrenceFromFinding(f report.Finding, scanRoot string) (Occurrence, bool) {
	loc := portableLocation(f.Location.Path, scanRoot)
	if loc == "" {
		return Occurrence{}, false
	}
	occ := Occurrence{Location: loc}
	if f.Location.StartLine != nil && *f.Location.StartLine > 0 {
		line := *f.Location.StartLine
		occ.Line = &line
	}
	return occ, true
}

func portableLocation(path, scanRoot string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	path = filepath.ToSlash(path)
	if filepath.IsAbs(path) || looksAbsolute(path) {
		if scanRoot != "" {
			if rel, err := filepath.Rel(scanRoot, path); err == nil && rel != "" && !strings.HasPrefix(rel, "..") {
				path = filepath.ToSlash(rel)
			} else {
				path = filepath.Base(path)
			}
		} else {
			path = filepath.Base(path)
		}
	}
	path = strings.TrimPrefix(path, "./")
	if path == "." || path == "" || looksAbsolute(path) {
		return ""
	}
	return path
}

func looksAbsolute(path string) bool {
	if strings.HasPrefix(path, "/") {
		return true
	}
	// Windows drive path such as C:/repo/file.go
	if len(path) >= 3 && path[1] == ':' && (path[2] == '/' || path[2] == '\\') {
		return true
	}
	return false
}

func portableTargetName(targetPath string) string {
	targetPath = strings.TrimSpace(targetPath)
	if targetPath == "" {
		return "unknown"
	}
	if filepath.IsAbs(targetPath) || strings.ContainsAny(targetPath, `/\`) {
		base := filepath.Base(targetPath)
		if base == "." || base == string(filepath.Separator) || base == "" {
			return "unknown"
		}
		return base
	}
	return targetPath
}

func componentRef(name, param, prim string) string {
	parts := []string{"crypto", sanitizeRef(name)}
	if param != "" {
		parts = append(parts, sanitizeRef(param))
	}
	if prim != "" {
		parts = append(parts, sanitizeRef(prim))
	}
	return strings.Join(parts, "-")
}

func sanitizeRef(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "asset"
	}
	return out
}

func newSerialNumber() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Extremely unlikely; keep a RFC 4122-shaped value rather than a scaffold id.
		now := time.Now().UnixNano()
		for i := 0; i < 8; i++ {
			b[i] = byte(now >> (8 * i))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
