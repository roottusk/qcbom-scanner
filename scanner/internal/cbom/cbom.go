// Package cbom emits a CycloneDX-shaped CBOM documenting crypto assets
// discovered by the scanner (CycloneDX 1.7 cryptoProperties + registry refs).
//
// CBOM = Cryptographic Bill of Materials — an inventory of crypto assets and
// how they are used, separate from a software SBOM (dependency inventory).
package cbom

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom/registry"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
)

// Document is a trimmed CycloneDX-shaped CBOM (not a full schema validator).
type Document struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
	Notes        []string     `json:"x-qcbom-notes,omitempty"`
}

// Metadata is CycloneDX metadata.
type Metadata struct {
	Timestamp string         `json:"timestamp"`
	Tools     []Tool         `json:"tools,omitempty"`
	Component *RootComponent `json:"component,omitempty"`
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
	ExternalReferences []ExternalReference `json:"externalReferences,omitempty"`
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
	AssetType                string               `json:"assetType"`
	AlgorithmProperties      *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	NISTQuantumSecurityLevel *int                 `json:"nistQuantumSecurityLevel,omitempty"`
}

// AlgorithmProperties documents primitive / parameter / registry family.
type AlgorithmProperties struct {
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Primitive              string `json:"primitive,omitempty"`
	AlgorithmFamily        string `json:"algorithmFamily,omitempty"`
	ExecutionEnvironment   string `json:"executionEnvironment,omitempty"`
	ImplementationPlatform string `json:"implementationPlatform,omitempty"`
}

// Dependency is a provides/uses placeholder edge.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Placeholder builds a CBOM from findings, attaching CycloneDX cryptography
// registry references when a curated mapping exists. Unmapped algorithms keep
// their local name and do not fail the export.
func Placeholder(targetPath, scannerVersion string, findings []report.Finding) Document {
	comps := make([]Component, 0, len(findings))
	var unmapped []string
	for _, f := range findings {
		ref := f.CBOMComponentRef
		if ref == "" {
			ref = f.FindingID
		}
		algProps := &AlgorithmProperties{
			ParameterSetIdentifier: f.Crypto.ParamSet,
			Primitive:              f.Crypto.Primitive,
			ExecutionEnvironment:   "other",
			ImplementationPlatform: "generic",
		}
		comp := Component{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   f.Crypto.Name,
			CryptoProperties: &CryptoProperties{
				AssetType:           "algorithm",
				AlgorithmProperties: algProps,
			},
		}
		if reg, ok := registry.Lookup(f.Crypto.Name); ok {
			algProps.AlgorithmFamily = reg.Family
			comp.ExternalReferences = []ExternalReference{{
				Type:    "documentation",
				URL:     reg.RegistryURL,
				Comment: fmt.Sprintf("CycloneDX cryptography registry family: %s", reg.Family),
			}}
		} else {
			unmapped = append(unmapped, f.Crypto.Name)
			log.Printf("cbom: no CycloneDX cryptography registry mapping for %q; keeping local name", f.Crypto.Name)
		}
		comps = append(comps, comp)
	}

	notes := []string{
		"CycloneDX CBOM with cryptoProperties; algorithmFamily + externalReferences when mapped.",
		"Target interchange: CycloneDX CBOM v1.7 cryptography registry (offline curated table).",
		"Generate is primary; consume of external CBOMs is a later phase.",
	}
	if p := registry.ProvenanceInfo(); p.RegistryURL != "" {
		notes = append(notes, fmt.Sprintf("Registry mapping source: %s (defs updated %s).", p.RegistryURL, p.DefsLastUpdated))
	}
	if len(unmapped) > 0 {
		notes = append(notes, fmt.Sprintf("Unmapped local algorithm names (kept as-is): %v", uniqueStrings(unmapped)))
	}

	return Document{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: fmt.Sprintf("urn:uuid:qcbom-scaffold-%d", time.Now().UnixNano()),
		Version:      1,
		Metadata: Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []Tool{{
				Vendor:  "qcbom-scanner",
				Name:    "qcbom",
				Version: scannerVersion,
			}},
			Component: &RootComponent{
				Type: "application",
				Name: targetPath,
			},
		},
		Components: comps,
		Notes:      notes,
	}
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
