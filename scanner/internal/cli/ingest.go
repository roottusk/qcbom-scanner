package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/roottusk/qcbom-scanner/scanner/internal/githubapi"
	"github.com/roottusk/qcbom-scanner/scanner/internal/ingest"
)

func runIngest(args []string) error {
	opts, err := parseIngestArgs(args)
	if err != nil {
		if err.Error() == "help" {
			printIngestUsage()
			return nil
		}
		return fmt.Errorf("usage: qcbom ingest --org NAME | --user NAME [--limit N] [--out DIR]: %w", err)
	}

	token, authSource := githubapi.ResolveToken()
	client := githubapi.New(token)

	sum, err := ingest.Run(context.Background(), ingest.Options{
		Kind:            opts.kind,
		Name:            opts.name,
		Limit:           opts.limit,
		OutDir:          opts.outDir,
		CacheDir:        opts.cacheDir,
		IncludeForks:    opts.includeForks,
		IncludeArchived: opts.includeArchived,
		ScannerVersion:  Version,
		AuthSource:      authSource,
		Lister:          client,
		Cloner:          ingest.GitCloner{Token: token},
	})
	if err != nil {
		return err
	}

	fmt.Print(ingest.FormatSummary(sum))
	fmt.Printf("\nwrote %s\n", filepath.Join(opts.outDir, "inventory-summary.json"))
	fmt.Printf("wrote %s\n", filepath.Join(opts.outDir, "inventory-summary.txt"))
	if sum.ReposFailed > 0 {
		return fmt.Errorf("%d repositor%s failed during ingest", sum.ReposFailed, pluralY(sum.ReposFailed))
	}
	return nil
}

type ingestArgs struct {
	kind            githubapi.Kind
	name            string
	limit           int
	outDir          string
	cacheDir        string
	includeForks    bool
	includeArchived bool
}

func parseIngestArgs(args []string) (ingestArgs, error) {
	out := ingestArgs{
		outDir:   filepath.Join("out", "ingest"),
		cacheDir: ".qcbom-cache",
	}
	var org, user string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--help" || a == "-h":
			return ingestArgs{}, fmt.Errorf("help")
		case a == "--org":
			if i+1 >= len(args) {
				return ingestArgs{}, fmt.Errorf("--org requires a name")
			}
			org = args[i+1]
			i++
		case strings.HasPrefix(a, "--org="):
			org = strings.TrimPrefix(a, "--org=")
		case a == "--user":
			if i+1 >= len(args) {
				return ingestArgs{}, fmt.Errorf("--user requires a name")
			}
			user = args[i+1]
			i++
		case strings.HasPrefix(a, "--user="):
			user = strings.TrimPrefix(a, "--user=")
		case a == "--limit":
			if i+1 >= len(args) {
				return ingestArgs{}, fmt.Errorf("--limit requires a number")
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				return ingestArgs{}, fmt.Errorf("--limit must be a non-negative integer")
			}
			out.limit = n
			i++
		case strings.HasPrefix(a, "--limit="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "--limit="))
			if err != nil || n < 0 {
				return ingestArgs{}, fmt.Errorf("--limit must be a non-negative integer")
			}
			out.limit = n
		case a == "--out" || a == "-o":
			if i+1 >= len(args) {
				return ingestArgs{}, fmt.Errorf("%s requires a directory argument", a)
			}
			out.outDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--out="):
			out.outDir = strings.TrimPrefix(a, "--out=")
		case a == "--cache":
			if i+1 >= len(args) {
				return ingestArgs{}, fmt.Errorf("--cache requires a directory argument")
			}
			out.cacheDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--cache="):
			out.cacheDir = strings.TrimPrefix(a, "--cache=")
		case a == "--include-forks":
			out.includeForks = true
		case a == "--include-archived":
			out.includeArchived = true
		case strings.HasPrefix(a, "-"):
			return ingestArgs{}, fmt.Errorf("unknown flag %q", a)
		default:
			return ingestArgs{}, fmt.Errorf("unexpected argument %q", a)
		}
	}

	org = strings.TrimSpace(org)
	user = strings.TrimSpace(user)
	switch {
	case org != "" && user != "":
		return ingestArgs{}, fmt.Errorf("use either --org or --user, not both")
	case org != "":
		out.kind = githubapi.KindOrg
		out.name = org
	case user != "":
		out.kind = githubapi.KindUser
		out.name = user
	default:
		return ingestArgs{}, fmt.Errorf("specify --org NAME or --user NAME")
	}
	return out, nil
}

func printIngestUsage() {
	fmt.Print(strings.TrimSpace(`
qcbom ingest — list GitHub repos, retain local clones, scan each tree

Usage:
  qcbom ingest --org NAME [--limit N] [--out DIR] [--cache DIR]
  qcbom ingest --user NAME [--limit N] [--out DIR] [--cache DIR]

Flags:
  --limit N              Scan at most N eligible repos (0 = no cap)
  --out DIR              Per-repo reports + aggregate summary (default out/ingest)
  --cache DIR            Retained clone cache (default .qcbom-cache)
  --include-forks        Scan forks (skipped by default)
  --include-archived     Scan archived repos (skipped by default)

Auth:
  Public repos work without a token. For private repos, use a local
  GITHUB_TOKEN / GH_TOKEN or an already-logged-in gh CLI. Tokens are
  never printed.
`) + "\n")
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}
