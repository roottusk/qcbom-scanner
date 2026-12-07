// Package cbom emits a minimal CycloneDX CBOM placeholder documenting the
// intended interchange schema (CycloneDX 1.6+ cryptoProperties).
//
// CBOM = Cryptographic Bill of Materials — an inventory of crypto assets and
// how they are used, separate from a software SBOM (dependency inventory).
package cbom

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
)

// Document is a trimmed CycloneDX-shaped placeholder (not a full validator).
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

// Component is a crypto asset placeholder with intended cryptoProperties shape.
type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
}

// CryptoProperties mirrors the CycloneDX CBOM extension fields we intend to fill.
type CryptoProperties struct {
	AssetType                string               `json:"assetType"`
	AlgorithmProperties      *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	NISTQuantumSecurityLevel *int                 `json:"nistQuantumSecurityLevel,omitempty"`
}

// AlgorithmProperties documents primitive / parameter intent.
type AlgorithmProperties struct {
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Primitive              string `json:"primitive,omitempty"`
	ExecutionEnvironment   string `json:"executionEnvironment,omitempty"`
	ImplementationPlatform string `json:"implementationPlatform,omitempty"`
}

// Dependency is a provides/uses placeholder edge.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Placeholder builds a minimal CBOM documenting the intended schema from findings.
func Placeholder(targetPath, scannerVersion string, findings []report.Finding) Document {
	comps := make([]Component, 0, len(findings))
	for _, f := range findings {
		ref := f.CBOMComponentRef
		if ref == "" {
			ref = f.FindingID
		}
		comps = append(comps, Component{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   f.Crypto.Name,
			CryptoProperties: &CryptoProperties{
				AssetType: "algorithm",
				AlgorithmProperties: &AlgorithmProperties{
					ParameterSetIdentifier: f.Crypto.ParamSet,
					Primitive:              f.Crypto.Primitive,
					ExecutionEnvironment:   "other",
					ImplementationPlatform: "generic",
				},
			},
		})
	}

	return Document{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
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
		Notes: []string{
			"Placeholder CBOM for schema documentation — not a validated CycloneDX export yet.",
			"Target interchange: CycloneDX CBOM v1.6+/1.7 with cryptoProperties.",
			"Generate is primary; consume of external CBOMs is a later phase.",
		},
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
