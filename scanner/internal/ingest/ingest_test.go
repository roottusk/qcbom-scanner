package ingest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/roottusk/qcbom-scanner/scanner/internal/githubapi"
)

type fakeLister struct {
	repos []githubapi.Repo
	err   error
	kind  githubapi.Kind
	name  string
}

func (f *fakeLister) ListRepos(ctx context.Context, kind githubapi.Kind, name string) ([]githubapi.Repo, error) {
	f.kind = kind
	f.name = name
	return f.repos, f.err
}

func TestIngestSkipsForksAndWritesPerRepoPlusSummary(t *testing.T) {
	fixture := fixtureRepo(t, "python-rsa")
	clean := fixtureRepo(t, "clean-nocrrypto")

	srcCrypto := makeLocalGitRepo(t, fixture)
	srcClean := makeLocalGitRepo(t, clean)

	lister := &fakeLister{repos: []githubapi.Repo{
		{Name: "crypto-app", FullName: "acme/crypto-app", CloneURL: srcCrypto, DefaultBranch: "main"},
		{Name: "forked", FullName: "acme/forked", CloneURL: srcCrypto, DefaultBranch: "main", Fork: true},
		{Name: "old", FullName: "acme/old", CloneURL: srcCrypto, DefaultBranch: "main", Archived: true},
		{Name: "clean", FullName: "acme/clean", CloneURL: srcClean, DefaultBranch: "main"},
		{Name: "other", FullName: "other/other", CloneURL: srcClean, DefaultBranch: "main"},
	}}

	outDir := t.TempDir()
	cacheDir := t.TempDir()
	sum, err := Run(context.Background(), Options{
		Kind:           githubapi.KindOrg,
		Name:           "acme",
		OutDir:         outDir,
		CacheDir:       cacheDir,
		ScannerVersion: "test",
		AuthSource:     "none",
		Lister:         lister,
		Cloner:         GitCloner{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if lister.kind != githubapi.KindOrg || lister.name != "acme" {
		t.Fatalf("listed %s %s", lister.kind, lister.name)
	}
	if sum.ReposListed != 5 || sum.ReposScanned != 2 || sum.ReposSkipped != 3 {
		t.Fatalf("summary counts listed=%d scanned=%d skipped=%d failed=%d", sum.ReposListed, sum.ReposScanned, sum.ReposSkipped, sum.ReposFailed)
	}
	if sum.Findings == 0 {
		t.Fatal("expected findings from python-rsa fixture")
	}

	mustExist(t, filepath.Join(outDir, "inventory-summary.json"))
	mustExist(t, filepath.Join(outDir, "inventory-summary.txt"))
	mustExist(t, filepath.Join(outDir, "repos", "acme", "crypto-app", "report.json"))
	mustExist(t, filepath.Join(outDir, "repos", "acme", "crypto-app", "findings.json"))
	mustExist(t, filepath.Join(outDir, "repos", "acme", "crypto-app", "cbom.json"))
	mustExist(t, filepath.Join(outDir, "repos", "acme", "crypto-app", "cbom-1.6.json"))
	mustExist(t, filepath.Join(cacheDir, "github", "acme", "crypto-app", ".git"))

	if _, err := os.Stat(filepath.Join(outDir, "repos", "acme", "forked")); !os.IsNotExist(err) {
		t.Fatal("fork should not be scanned by default")
	}
}

func TestIngestLimit(t *testing.T) {
	src := makeLocalGitRepo(t, fixtureRepo(t, "clean-nocrrypto"))
	lister := &fakeLister{repos: []githubapi.Repo{
		{Name: "a", FullName: "acme/a", CloneURL: src, DefaultBranch: "main"},
		{Name: "b", FullName: "acme/b", CloneURL: src, DefaultBranch: "main"},
	}}
	sum, err := Run(context.Background(), Options{
		Kind:           githubapi.KindUser,
		Name:           "acme",
		Limit:          1,
		OutDir:         t.TempDir(),
		CacheDir:       t.TempDir(),
		ScannerVersion: "test",
		Lister:         lister,
		Cloner:         GitCloner{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.ReposScanned != 1 {
		t.Fatalf("scanned=%d", sum.ReposScanned)
	}
	var limited bool
	for _, r := range sum.Repos {
		if r.SkipReason == "limit" {
			limited = true
		}
	}
	if !limited {
		t.Fatal("expected a repo skipped due to --limit")
	}
}

func TestGitClonerReusesRetainedClone(t *testing.T) {
	src := makeLocalGitRepo(t, fixtureRepo(t, "clean-nocrrypto"))
	dest := filepath.Join(t.TempDir(), "clone")
	c := GitCloner{}
	sha1, err := c.Ensure(context.Background(), src, dest, "main")
	if err != nil {
		t.Fatal(err)
	}
	sha2, err := c.Ensure(context.Background(), src, dest, "main")
	if err != nil {
		t.Fatal(err)
	}
	if sha1 == "" || sha1 != sha2 {
		t.Fatalf("sha1=%s sha2=%s", sha1, sha2)
	}
}

func fixtureRepo(t *testing.T, name string) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", name)
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func makeLocalGitRepo(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	copyTree(t, src, dir)
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=qcbom", "GIT_AUTHOR_EMAIL=qcbom@example.com", "GIT_COMMITTER_NAME=qcbom", "GIT_COMMITTER_EMAIL=qcbom@example.com")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("add", ".")
	run("commit", "-m", "fixture")
	return dir
}

func copyTree(t *testing.T, src, dest string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode())
	})
	if err != nil {
		t.Fatal(err)
	}
}

func mustExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("missing %s: %v", path, err)
	}
}
