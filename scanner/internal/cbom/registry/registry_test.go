package registry_test

import (
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom/registry"
)

func TestLookupMVPAlgorithms(t *testing.T) {
	cases := []struct {
		local  string
		family string
	}{
		{"RS256", "RSASSA-PKCS1"},
		{"SHA256withRSA", "RSASSA-PKCS1"},
		{"ECDSA", "ECDSA"},
		{"ES256", "ECDSA"},
		{"AES-GCM", "AES"},
		{"AES/GCM", "AES"},
		{"SHA-256", "SHA-2"},
		{"SHA256", "SHA-2"},
		{"bcrypt", "bcrypt"},
		{"ML-KEM-768", "ML-KEM"},
	}
	for _, tc := range cases {
		ref, ok := registry.Lookup(tc.local)
		if !ok {
			t.Fatalf("Lookup(%q) miss", tc.local)
		}
		if ref.Family != tc.family {
			t.Fatalf("Lookup(%q).Family=%q want %q", tc.local, ref.Family, tc.family)
		}
		if ref.RegistryURL == "" {
			t.Fatalf("Lookup(%q) missing RegistryURL", tc.local)
		}
	}
}

func TestLookupUnmapped(t *testing.T) {
	_, ok := registry.Lookup("RSA")
	if ok {
		t.Fatal("bare RSA should stay unmapped so the scheme is not guessed")
	}
	_, ok = registry.Lookup("rsa")
	if ok {
		t.Fatal("bare RSA should stay unmapped so the scheme is not guessed")
	}
	_, ok = registry.Lookup("BouncyCastle")
	if ok {
		t.Fatal("library names should stay unmapped")
	}
	_, ok = registry.Lookup("cryptography")
	if ok {
		t.Fatal("library names should stay unmapped")
	}
	_, ok = registry.Lookup("")
	if ok {
		t.Fatal("empty name should miss")
	}
}

func TestProvenance(t *testing.T) {
	if err := registry.LoadError(); err != nil {
		t.Fatal(err)
	}
	p := registry.ProvenanceInfo()
	if p.RegistryURL == "" || p.DefsURL == "" {
		t.Fatalf("incomplete provenance: %+v", p)
	}
}
