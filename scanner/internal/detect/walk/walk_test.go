package walk

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestReadFileExactAndOverLimit(t *testing.T) {
	dir := t.TempDir()

	exactPath := filepath.Join(dir, "exact.py")
	exactData := bytes.Repeat([]byte("a"), int(MaxFileBytes))
	if err := os.WriteFile(exactPath, exactData, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ReadFile(exactPath)
	if err != nil {
		t.Fatal(err)
	}
	if res.Truncated {
		t.Fatal("file of exact MaxFileBytes should not be truncated")
	}
	if res.SizeBytes != MaxFileBytes || int64(len(res.Data)) != MaxFileBytes {
		t.Fatalf("size=%d len=%d want %d", res.SizeBytes, len(res.Data), MaxFileBytes)
	}

	overPath := filepath.Join(dir, "over.py")
	overData := bytes.Repeat([]byte("b"), int(MaxFileBytes)+37)
	if err := os.WriteFile(overPath, overData, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err = ReadFile(overPath)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("file over MaxFileBytes must be marked truncated")
	}
	if res.SizeBytes != MaxFileBytes+37 {
		t.Fatalf("size=%d want %d", res.SizeBytes, MaxFileBytes+37)
	}
	if int64(len(res.Data)) != MaxFileBytes {
		t.Fatalf("len(Data)=%d want %d", len(res.Data), MaxFileBytes)
	}
}

func TestFormatReadErrorStripsHostPath(t *testing.T) {
	err := &os.PathError{
		Op:   "open",
		Path: "/home/dev/private-host/repo/secret.py",
		Err:  fs.ErrPermission,
	}
	got := FormatReadError(err)
	if strings.Contains(got, "/home/dev") || strings.Contains(got, "secret.py") {
		t.Fatalf("read error leaked path: %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "permission") {
		t.Fatalf("expected permission reason, got %q", got)
	}
}

func TestInventoryRecordsExcludedDirsAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "pkg", "index.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "src", "app.py")
	if err := os.WriteFile(target, []byte("print(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(target, filepath.Join(dir, "src", "link.py")); err != nil {
			t.Fatal(err)
		}
	}

	inv, err := Inventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.RegularFiles) != 1 || inv.RegularFiles[0].Rel != "src/app.py" {
		t.Fatalf("regular files=%+v", inv.RegularFiles)
	}
	var sawNodeModules, sawSymlink bool
	for _, s := range inv.Skipped {
		if s.Path == "node_modules" && s.Kind == "dir" && s.Reason != "" {
			sawNodeModules = true
		}
		if s.Path == "src/link.py" && s.Kind == "symlink" && s.Reason != "" {
			sawSymlink = true
		}
	}
	if !sawNodeModules {
		t.Fatalf("expected node_modules in skipped, got %+v", inv.Skipped)
	}
	if runtime.GOOS != "windows" && !sawSymlink {
		t.Fatalf("expected src/link.py symlink in skipped, got %+v", inv.Skipped)
	}
}
