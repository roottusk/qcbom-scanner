// Package registry maps locally detected algorithm names to CycloneDX
// cryptography registry family identifiers for CBOM export.
//
// The mapping table is embedded (offline-friendly). Scan time never fetches
// the network. See mapping.json provenance for optional refresh notes.
//
// Registry home: https://cyclonedx.org/registry/cryptography/
package registry

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

//go:embed mapping.json
var mappingJSON []byte

// Entry is one curated local-name → registry-family mapping.
type Entry struct {
	LocalNames  []string `json:"localNames"`
	Family      string   `json:"family"`
	PatternHint string   `json:"patternHint,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// Provenance documents where the curated table came from.
type Provenance struct {
	RegistryURL     string `json:"registryURL"`
	DefsURL         string `json:"defsURL"`
	DefsLastUpdated string `json:"defsLastUpdated"`
	CuratedAt       string `json:"curatedAt"`
	RefreshNotes    string `json:"refreshNotes"`
}

type fileShape struct {
	Provenance Provenance `json:"provenance"`
	Entries    []Entry    `json:"entries"`
}

// Ref is a resolved registry reference for a detected algorithm.
type Ref struct {
	Family      string
	RegistryURL string
	PatternHint string
	Note        string
}

var (
	loadOnce   sync.Once
	loadErr    error
	byName     map[string]Entry
	provenance Provenance
)

func load() {
	loadOnce.Do(func() {
		var doc fileShape
		if err := json.Unmarshal(mappingJSON, &doc); err != nil {
			loadErr = fmt.Errorf("cbom/registry: parse mapping.json: %w", err)
			byName = map[string]Entry{}
			return
		}
		provenance = doc.Provenance
		byName = make(map[string]Entry, len(doc.Entries)*4)
		for _, e := range doc.Entries {
			for _, name := range e.LocalNames {
				key := normalize(name)
				if key == "" {
					continue
				}
				byName[key] = e
			}
		}
	})
}

// Lookup returns a registry Ref for a local detector algorithm name.
// ok is false when the name is not in the curated table (caller should keep
// the local name and continue — do not fail the scan).
func Lookup(localName string) (Ref, bool) {
	load()
	if loadErr != nil {
		return Ref{}, false
	}
	e, ok := byName[normalize(localName)]
	if !ok {
		return Ref{}, false
	}
	url := provenance.RegistryURL
	if url == "" {
		url = "https://cyclonedx.org/registry/cryptography/"
	}
	return Ref{
		Family:      e.Family,
		RegistryURL: url,
		PatternHint: e.PatternHint,
		Note:        e.Note,
	}, true
}

// ProvenanceInfo returns embedded mapping provenance (for docs / notes).
func ProvenanceInfo() Provenance {
	load()
	return provenance
}

// LoadError exposes embed/parse failures (nil in normal operation).
func LoadError() error {
	load()
	return loadErr
}

func normalize(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ToUpper(s)
	s = strings.ReplaceAll(s, "_", "-")
	return s
}
