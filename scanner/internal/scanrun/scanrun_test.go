package scanrun_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/cbom"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect"
	"github.com/roottusk/qcbom-scanner/scanner/internal/detect/walk"
	"github.com/roottusk/qcbom-scanner/scanner/internal/discovery"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	"github.com/roottusk/qcbom-scanner/scanner/internal/scanrun"
)

func TestScanCoverageExplicitOmissionsAndSurfaces(t *testing.T) {
	repoDir := t.TempDir()
	outDir := t.TempDir()

	// Scanned Python file with RSA crypto usage.
	mustWrite(t, filepath.Join(repoDir, "src", "app.py"),
		"from cryptography.hazmat.primitives.asymmetric import rsa\n"+
			"key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")

	// Scanned lockfile.
	mustWrite(t, filepath.Join(repoDir, "requirements.txt"), "cryptography==42.0.0\n")

	// Truncated (>2 MiB) Python file with crypto usage inside the first 2 MiB.
	hugePy := "from cryptography.hazmat.primitives.asymmetric import ec\n" +
		"key = ec.generate_private_key(ec.SECP256R1())\n" +
		"# " + strings.Repeat("x", int(walk.MaxFileBytes)+4096) + "\n"
	mustWrite(t, filepath.Join(repoDir, "src", "huge.py"), hugePy)

	// Truncated (>2 MiB) Go file to verify Go detector also enforces & reports the 2 MiB cap.
	hugeGo := "package huge\nimport \"crypto/sha256\"\nfunc f() { _ = sha256.Sum256(nil) }\n" +
		"// " + strings.Repeat("g", int(walk.MaxFileBytes)+2048) + "\n"
	mustWrite(t, filepath.Join(repoDir, "src", "huge.go"), hugeGo)

	// Excluded directory (default skip list).
	mustWrite(t, filepath.Join(repoDir, "node_modules", "left-pad", "index.js"),
		"const crypto = require('crypto'); crypto.createHash('sha256');\n")

	// Excluded TypeScript declaration file.
	mustWrite(t, filepath.Join(repoDir, "src", "types.d.ts"), "export declare const x: string;\n")

	// Unsupported C file and extensionless file.
	mustWrite(t, filepath.Join(repoDir, "native", "crypto.c"),
		"#include <openssl/evp.h>\nint main(void) { return 0; }\n")
	mustWrite(t, filepath.Join(repoDir, "Makefile"), "all:\n\t@true\n")

	// Unreadable file: apply chmod 0000; if running as root or on an OS where
	// 0000 remains readable, fall back to the walk.OpenFile hook for that path.
	unreadablePath := filepath.Join(repoDir, "src", "unreadable.py")
	mustWrite(t, unreadablePath, "import hashlib\nhashlib.sha256(b'x')\n")
	if err := os.Chmod(unreadablePath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadablePath, 0o644) })

	if f, err := os.Open(unreadablePath); err == nil {
		_ = f.Close()
		prevOpen := walk.OpenFile
		walk.OpenFile = func(path string) (*os.File, error) {
			if filepath.Clean(path) == filepath.Clean(unreadablePath) {
				return nil, &os.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
			}
			return prevOpen(path)
		}
		t.Cleanup(func() { walk.OpenFile = prevOpen })
	}

	res, err := scanrun.Write(scanrun.Options{
		TargetPath:     repoDir,
		OutDir:         outDir,
		ScannerVersion: "test",
	})
	if err != nil {
		t.Fatalf("scanrun.Write: %v", err)
	}

	// Read back report.json from disk to verify serialized JSON shape.
	rawReport, err := os.ReadFile(res.ReportPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep report.Report
	if err := json.Unmarshal(rawReport, &rep); err != nil {
		t.Fatalf("unmarshal report.json: %v", err)
	}

	// Default scan reports ONLY active surfaces ("source", "lockfile").
	wantEnabled := []string{"source", "lockfile"}
	if !reflect.DeepEqual(rep.Surfaces, wantEnabled) {
		t.Fatalf("surfaces_enabled=%v want %v", rep.Surfaces, wantEnabled)
	}
	// Stub surfaces ("image", "binary") are explicitly reported as unsupported.
	wantUnsupported := map[string]bool{"image": false, "binary": false}
	for _, s := range rep.UnsupportedSurfaces {
		if _, ok := wantUnsupported[s.Surface]; !ok {
			t.Fatalf("unexpected unsupported surface %+v", s)
		}
		if strings.TrimSpace(s.Reason) == "" {
			t.Fatalf("unsupported surface %q missing reason", s.Surface)
		}
		wantUnsupported[s.Surface] = true
	}
	for name, seen := range wantUnsupported {
		if !seen {
			t.Fatalf("missing unsupported surface %q in %+v", name, rep.UnsupportedSurfaces)
		}
	}

	if rep.Coverage == nil {
		t.Fatal("report.json missing coverage")
	}
	cov := rep.Coverage
	if cov.MaxFileBytes != walk.MaxFileBytes {
		t.Fatalf("max_file_bytes=%d want %d", cov.MaxFileBytes, walk.MaxFileBytes)
	}
	if cov.Completeness != "incomplete" {
		t.Fatalf("completeness=%q want incomplete", cov.Completeness)
	}

	// Verify scanned files.
	scannedSet := toSet(cov.ScannedFiles)
	for _, want := range []string{"src/app.py", "src/huge.py", "src/huge.go", "requirements.txt"} {
		if !scannedSet[want] {
			t.Fatalf("expected %q in scanned_files, got %v", want, cov.ScannedFiles)
		}
	}
	for _, excluded := range []string{"src/unreadable.py", "node_modules/left-pad/index.js", "native/crypto.c", "src/types.d.ts"} {
		if scannedSet[excluded] {
			t.Fatalf("%q must not appear in scanned_files", excluded)
		}
	}

	// Verify skipped entries (excluded directory + *.d.ts).
	assertEntry(t, cov.Skipped, "node_modules", "dir", "excluded")
	assertEntry(t, cov.Skipped, "src/types.d.ts", "file", "declaration")

	// Verify truncated files (>2 MiB).
	assertTruncated(t, cov.TruncatedFiles, "src/huge.py", int64(len(hugePy)))
	assertTruncated(t, cov.TruncatedFiles, "src/huge.go", int64(len(hugeGo)))

	// Verify unreadable file with portable reason (no host path leak).
	unreadableEntry := assertEntry(t, cov.Unreadable, "src/unreadable.py", "file", "permission")
	if strings.Contains(unreadableEntry.Reason, repoDir) {
		t.Fatalf("unreadable reason leaked host path: %q", unreadableEntry.Reason)
	}

	// Verify unsupported files (C file + Makefile).
	assertEntry(t, cov.UnsupportedFiles, "native/crypto.c", "file", ".c")
	assertEntry(t, cov.UnsupportedFiles, "Makefile", "file", "unsupported")

	// Verify summary counts match bucket lengths.
	if cov.Summary.ScannedFiles != len(cov.ScannedFiles) ||
		cov.Summary.Skipped != len(cov.Skipped) ||
		cov.Summary.TruncatedFiles != len(cov.TruncatedFiles) ||
		cov.Summary.Unreadable != len(cov.Unreadable) ||
		cov.Summary.UnsupportedFiles != len(cov.UnsupportedFiles) {
		t.Fatalf("summary mismatch: %+v", cov.Summary)
	}

	// Verify all coverage paths are strictly repo-relative.
	for _, p := range cov.ScannedFiles {
		assertRepoRelative(t, p, repoDir)
	}
	for _, e := range cov.Skipped {
		assertRepoRelative(t, e.Path, repoDir)
	}
	for _, tr := range cov.TruncatedFiles {
		assertRepoRelative(t, tr.Path, repoDir)
	}
	for _, e := range cov.Unreadable {
		assertRepoRelative(t, e.Path, repoDir)
	}
	for _, e := range cov.UnsupportedFiles {
		assertRepoRelative(t, e.Path, repoDir)
	}

	// Verify findings in the first 2 MiB of huge.py were still detected.
	var sawHugeFinding bool
	for _, f := range rep.Findings {
		if f.Location.Path == "src/huge.py" && f.Crypto.Name == "ECDSA" {
			sawHugeFinding = true
		}
	}
	if !sawHugeFinding {
		t.Fatalf("expected ECDSA finding from first 2 MiB of src/huge.py, got %+v", rep.Findings)
	}

	// Verify both CycloneDX 1.7 (cbom.json) and 1.6 (cbom-1.6.json) pass official
	// schema validation, include compositions with aggregate=incomplete, and
	// do not leak absolute host paths.
	for _, tc := range []struct {
		spec string
		path string
	}{
		{cbom.Spec17, res.CBOMPath},
		{cbom.Spec16, res.CBOM16Path},
	} {
		raw, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := cbom.ValidateJSON(tc.spec, raw); err != nil {
			t.Fatalf("%s schema validation failed: %v", tc.spec, err)
		}
		if strings.Contains(string(raw), repoDir) {
			t.Fatalf("%s CBOM leaked absolute scan root %q", tc.spec, repoDir)
		}
		var doc cbom.Document
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Compositions) != 1 {
			t.Fatalf("%s expected 1 composition, got %+v", tc.spec, doc.Compositions)
		}
		comp := doc.Compositions[0]
		if comp.Aggregate != "incomplete" {
			t.Fatalf("%s composition aggregate=%q want incomplete", tc.spec, comp.Aggregate)
		}
		if doc.Metadata.Component == nil || doc.Metadata.Component.BOMRef == "" {
			t.Fatalf("%s missing metadata.component.bom-ref", tc.spec)
		}
		if !reflect.DeepEqual(comp.Assemblies, []string{doc.Metadata.Component.BOMRef}) {
			t.Fatalf("%s composition assemblies=%v want [%s]", tc.spec, comp.Assemblies, doc.Metadata.Component.BOMRef)
		}
		assertProperty(t, doc.Metadata.Properties, "qcbom:surfaces:enabled", "source,lockfile")
		assertProperty(t, doc.Metadata.Properties, "qcbom:surfaces:unsupported", "image,binary")
		assertProperty(t, doc.Metadata.Properties, "qcbom:coverage:completeness", "incomplete")
	}
}

func TestScanCoverageUnreadableViaPermissions(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission-based unreadable file test requires non-root POSIX user")
	}
	repoDir := t.TempDir()
	secret := filepath.Join(repoDir, "secret.py")
	mustWrite(t, secret, "import hashlib\n")
	if err := os.Chmod(secret, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secret, 0o644) })

	res, err := scanrun.Write(scanrun.Options{
		TargetPath:     repoDir,
		OutDir:         t.TempDir(),
		ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	entry := assertEntry(t, res.Report.Coverage.Unreadable, "secret.py", "file", "permission")
	if strings.Contains(entry.Reason, repoDir) {
		t.Fatalf("reason leaked host path: %q", entry.Reason)
	}
}

func TestScanCoverageUnreadableViaReadErrorHook(t *testing.T) {
	repoDir := t.TempDir()
	supported := filepath.Join(repoDir, "src", "broken.py")
	unsupported := filepath.Join(repoDir, "notes", "locked.txt")
	mustWrite(t, supported, "import hashlib\n")
	mustWrite(t, unsupported, "hello\n")

	prevOpen := walk.OpenFile
	walk.OpenFile = func(path string) (*os.File, error) {
		clean := filepath.Clean(path)
		if clean == filepath.Clean(supported) || clean == filepath.Clean(unsupported) {
			return nil, &os.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
		}
		return prevOpen(path)
	}
	t.Cleanup(func() { walk.OpenFile = prevOpen })

	res, err := scanrun.Write(scanrun.Options{
		TargetPath:     repoDir,
		OutDir:         t.TempDir(),
		ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	cov := res.Report.Coverage
	assertEntry(t, cov.Unreadable, "src/broken.py", "file", "permission")
	assertEntry(t, cov.Unreadable, "notes/locked.txt", "file", "permission")
	if len(cov.ScannedFiles) != 0 {
		t.Fatalf("unreadable files must not be in scanned_files: %v", cov.ScannedFiles)
	}
	if len(cov.UnsupportedFiles) != 0 {
		t.Fatalf("unreadable non-code file must be in unreadable, not unsupported_files: %+v", cov.UnsupportedFiles)
	}
}

func TestScanCoverageCompleteWithoutOmissionsOrStubs(t *testing.T) {
	repoDir := t.TempDir()
	mustWrite(t, filepath.Join(repoDir, "src", "app.py"),
		"from cryptography.hazmat.primitives.asymmetric import rsa\n"+
			"key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")

	scanRes, err := discovery.RunWithCoverage(repoDir, detect.Default())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(scanRes.SurfacesEnabled, []string{"source", "lockfile"}) {
		t.Fatalf("surfaces_enabled=%v", scanRes.SurfacesEnabled)
	}
	if len(scanRes.SurfacesUnsupported) != 0 {
		t.Fatalf("expected no unsupported surfaces for detect.Default(), got %+v", scanRes.SurfacesUnsupported)
	}
	if scanRes.Coverage.Completeness != "complete" {
		t.Fatalf("completeness=%q want complete (cov=%+v)", scanRes.Coverage.Completeness, scanRes.Coverage)
	}

	cov := report.CoverageFromDiscovery(scanRes.Coverage)
	for _, spec := range []string{cbom.Spec16, cbom.Spec17} {
		doc := cbom.Build(cbom.Options{
			TargetName:      "clean-complete",
			ScanRoot:        repoDir,
			ScannerVersion:  "test",
			SpecVersion:     spec,
			SurfacesEnabled: scanRes.SurfacesEnabled,
			Coverage:        cov,
		}, nil)
		if len(doc.Compositions) != 1 || doc.Compositions[0].Aggregate != "complete" {
			t.Fatalf("%s expected complete composition, got %+v", spec, doc.Compositions)
		}
		if err := cbom.ValidateDocument(doc); err != nil {
			t.Fatalf("%s schema validation failed: %v", spec, err)
		}
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func toSet(in []string) map[string]bool {
	m := make(map[string]bool, len(in))
	for _, s := range in {
		m[s] = true
	}
	return m
}

func assertEntry(t *testing.T, entries []report.CoverageEntry, path, kind, reasonSubstr string) report.CoverageEntry {
	t.Helper()
	for _, e := range entries {
		if e.Path == path {
			if e.Kind != kind {
				t.Fatalf("entry %q kind=%q want %q", path, e.Kind, kind)
			}
			if !strings.Contains(strings.ToLower(e.Reason), strings.ToLower(reasonSubstr)) {
				t.Fatalf("entry %q reason=%q does not contain %q", path, e.Reason, reasonSubstr)
			}
			return e
		}
	}
	t.Fatalf("missing coverage entry %q in %+v", path, entries)
	return report.CoverageEntry{}
}

func assertTruncated(t *testing.T, entries []report.TruncatedFile, path string, wantSize int64) {
	t.Helper()
	for _, tr := range entries {
		if tr.Path == path {
			if tr.SizeBytes != wantSize {
				t.Fatalf("truncated %q size_bytes=%d want %d", path, tr.SizeBytes, wantSize)
			}
			if tr.LimitBytes != walk.MaxFileBytes {
				t.Fatalf("truncated %q limit_bytes=%d want %d", path, tr.LimitBytes, walk.MaxFileBytes)
			}
			if !strings.Contains(strings.ToLower(tr.Reason), "2 mib") {
				t.Fatalf("truncated %q reason=%q missing 2 MiB mention", path, tr.Reason)
			}
			return
		}
	}
	t.Fatalf("missing truncated entry %q in %+v", path, entries)
}

func assertRepoRelative(t *testing.T, path, repoDir string) {
	t.Helper()
	if path == "" || filepath.IsAbs(path) || strings.HasPrefix(path, "/") || strings.HasPrefix(path, "..") || strings.Contains(path, `\`) || strings.Contains(path, repoDir) {
		t.Fatalf("coverage path is not portable repo-relative: %q", path)
	}
}

func assertProperty(t *testing.T, props []cbom.Property, name, want string) {
	t.Helper()
	for _, p := range props {
		if p.Name == name && p.Value == want {
			return
		}
	}
	t.Fatalf("missing metadata property %s=%q in %+v", name, want, props)
}
