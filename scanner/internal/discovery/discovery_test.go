package discovery

import "testing"

func TestStubScanReturnsEvidence(t *testing.T) {
	ev, err := StubScan("/tmp/demo-repo")
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) == 0 {
		t.Fatal("expected stub evidence")
	}
	for _, e := range ev {
		if e.Repo != "demo-repo" {
			t.Fatalf("repo=%s", e.Repo)
		}
		fact := e.ToFact()
		if fact.CryptoName == "" {
			t.Fatal("empty crypto name on fact")
		}
	}
}

func TestDefaultHooksCoverSurfaces(t *testing.T) {
	hooks := DefaultHooks()
	seen := map[Surface]bool{}
	for _, h := range hooks {
		seen[h.Surface()] = true
	}
	for _, s := range []Surface{SurfaceSource, SurfaceLockfile, SurfaceImage, SurfaceBinary} {
		if !seen[s] {
			t.Fatalf("missing hook for surface %s", s)
		}
	}
}

func TestImageBinaryStubsEmpty(t *testing.T) {
	for _, d := range []Detector{ImageStub(), BinaryStub()} {
		ev, err := d.Scan(".")
		if err != nil {
			t.Fatal(err)
		}
		if len(ev) != 0 {
			t.Fatalf("%s should return empty", d.ID())
		}
	}
}
