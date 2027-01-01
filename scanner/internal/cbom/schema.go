package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var (
	schemaOnce sync.Once
	schema16   *jsonschema.Schema
	schema17   *jsonschema.Schema
	schemaErr  error
)

// ValidateJSON checks a CBOM document against the official CycloneDX schema
// for specVersion 1.6 or 1.7.
func ValidateJSON(specVersion string, raw []byte) error {
	schema, err := compiledSchema(specVersion)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("parse CBOM JSON: %w", err)
	}
	if err := schema.Validate(inst); err != nil {
		return fmt.Errorf("CycloneDX %s schema: %w", specVersion, err)
	}
	return nil
}

// ValidateDocument marshals doc and checks it against the official schema.
func ValidateDocument(doc Document) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return ValidateJSON(doc.SpecVersion, raw)
}

func compiledSchema(specVersion string) (*jsonschema.Schema, error) {
	schemaOnce.Do(loadSchemas)
	if schemaErr != nil {
		return nil, schemaErr
	}
	switch specVersion {
	case Spec16:
		return schema16, nil
	case Spec17:
		return schema17, nil
	default:
		return nil, fmt.Errorf("unsupported CycloneDX spec version %q", specVersion)
	}
}

func loadSchemas() {
	root, err := schemaRoot()
	if err != nil {
		schemaErr = err
		return
	}
	schema16, err = compileSchemaDir(filepath.Join(root, "1.6"), "http://cyclonedx.org/schema/bom-1.6.schema.json", []string{
		"bom-1.6.schema.json",
		"jsf-0.82.schema.json",
		"spdx.schema.json",
	})
	if err != nil {
		schemaErr = err
		return
	}
	schema17, err = compileSchemaDir(filepath.Join(root, "1.7"), "http://cyclonedx.org/schema/bom-1.7.schema.json", []string{
		"bom-1.7.schema.json",
		"jsf-0.82.schema.json",
		"spdx.schema.json",
		"cryptography-defs.schema.json",
	})
	if err != nil {
		schemaErr = err
	}
}

func compileSchemaDir(dir, rootURL string, files []string) (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, name := range files {
		path := filepath.Join(dir, name)
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open schema %s: %w", path, err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("parse schema %s: %w", path, err)
		}
		url := "http://cyclonedx.org/schema/" + name
		if err := c.AddResource(url, doc); err != nil {
			return nil, fmt.Errorf("add schema %s: %w", url, err)
		}
		// Relative $ref values resolve against the referring schema URL, so
		// also register the sibling filename next to the BOM schema.
		if name != filepath.Base(rootURL) {
			rel := schemaDirURL(rootURL) + name
			if rel != url {
				_ = c.AddResource(rel, doc)
			}
		}
	}
	return c.Compile(rootURL)
}

func schemaDirURL(rootURL string) string {
	if i := strings.LastIndex(rootURL, "/"); i >= 0 {
		return rootURL[:i+1]
	}
	return rootURL
}

func schemaRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "schema"), nil
}
