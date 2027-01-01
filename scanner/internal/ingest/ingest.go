// Package ingest lists GitHub org/user repositories, retains local clones,
// and runs the existing scanner on each tree.
//
// This is CLI/local inventory: clones stay on disk for later rescans.
// SaaS encrypted org-isolated storage is a later phase.
package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/roottusk/qcbom-scanner/scanner/internal/githubapi"
	"github.com/roottusk/qcbom-scanner/scanner/internal/report"
	"github.com/roottusk/qcbom-scanner/scanner/internal/scanrun"
)

// Lister lists repositories for a GitHub org or user.
type Lister interface {
	ListRepos(ctx context.Context, kind githubapi.Kind, name string) ([]githubapi.Repo, error)
}

// Cloner retains a local checkout of one repository.
type Cloner interface {
	Ensure(ctx context.Context, cloneURL, dest, defaultBranch string) (commitSHA string, err error)
}

// Options configure one ingest run.
type Options struct {
	Kind            githubapi.Kind
	Name            string
	Limit           int
	OutDir          string
	CacheDir        string
	IncludeForks    bool
	IncludeArchived bool
	ScannerVersion  string
	AuthSource      string // non-secret label
	Lister          Lister
	Cloner          Cloner
	Now             func() time.Time
}

// RepoResult is one repository row in the aggregate inventory.
type RepoResult struct {
	FullName       string `json:"full_name"`
	Status         string `json:"status"` // scanned | skipped | failed
	SkipReason     string `json:"skip_reason,omitempty"`
	Error          string `json:"error,omitempty"`
	Private        bool   `json:"private"`
	Fork           bool   `json:"fork"`
	Archived       bool   `json:"archived"`
	DefaultBranch  string `json:"default_branch,omitempty"`
	CommitSHA      string `json:"commit_sha,omitempty"`
	ClonePath      string `json:"clone_path,omitempty"`
	OutDir         string `json:"out_dir,omitempty"`
	Findings       int    `json:"findings"`
	MigrationDebt  int    `json:"migration_debt"`
	InventoryNotes int    `json:"inventory_notes"`
	PQCAligned     int    `json:"pqc_aligned"`
	OtherFindings  int    `json:"other_findings"`
}

// Summary is the aggregate inventory written after ingest.
type Summary struct {
	SchemaVersion  string       `json:"schema_version"`
	ScannerVersion string       `json:"scanner_version"`
	Mode           string       `json:"mode"`
	OwnerKind      string       `json:"owner_kind"`
	Owner          string       `json:"owner"`
	AuthSource     string       `json:"auth_source"`
	StartedAt      time.Time    `json:"started_at"`
	FinishedAt     time.Time    `json:"finished_at"`
	CacheDir       string       `json:"cache_dir"`
	OutDir         string       `json:"out_dir"`
	ReposListed    int          `json:"repos_listed"`
	ReposEligible  int          `json:"repos_eligible"`
	ReposScanned   int          `json:"repos_scanned"`
	ReposSkipped   int          `json:"repos_skipped"`
	ReposFailed    int          `json:"repos_failed"`
	Findings       int          `json:"findings"`
	MigrationDebt  int          `json:"migration_debt"`
	InventoryNotes int          `json:"inventory_notes"`
	PQCAligned     int          `json:"pqc_aligned"`
	OtherFindings  int          `json:"other_findings"`
	Repos          []RepoResult `json:"repos"`
	Notes          []string     `json:"notes"`
}

const summarySchema = "0.1.0"

// Run lists, clones, scans, and writes per-repo outputs plus an aggregate summary.
func Run(ctx context.Context, opts Options) (Summary, error) {
	if opts.Lister == nil {
		return Summary{}, fmt.Errorf("ingest lister is required")
	}
	if opts.Cloner == nil {
		return Summary{}, fmt.Errorf("ingest cloner is required")
	}
	if opts.Name == "" {
		return Summary{}, fmt.Errorf("github org or user name is required")
	}
	if opts.OutDir == "" {
		opts.OutDir = filepath.Join("out", "ingest")
	}
	if opts.CacheDir == "" {
		opts.CacheDir = ".qcbom-cache"
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.AuthSource == "" {
		opts.AuthSource = "none"
	}

	started := opts.Now()
	repos, err := opts.Lister.ListRepos(ctx, opts.Kind, opts.Name)
	if err != nil {
		return Summary{}, err
	}

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return Summary{}, err
	}
	if err := os.MkdirAll(opts.CacheDir, 0o755); err != nil {
		return Summary{}, err
	}

	sum := Summary{
		SchemaVersion:  summarySchema,
		ScannerVersion: opts.ScannerVersion,
		Mode:           "cli_ingest",
		OwnerKind:      string(opts.Kind),
		Owner:          opts.Name,
		AuthSource:     opts.AuthSource,
		StartedAt:      started,
		CacheDir:       opts.CacheDir,
		OutDir:         opts.OutDir,
		ReposListed:    len(repos),
		Repos:          make([]RepoResult, 0, len(repos)),
		Notes: []string{
			"Crypto inventory across GitHub repositories for migration planning.",
			"Forks and archived repos are skipped unless --include-forks / --include-archived.",
			"Clones are retained locally under the cache directory.",
			"Classification uses the nist_pqc ruleset (inventory + migration debt, not urgent alerts).",
		},
	}

	scanned := 0
	for _, repo := range repos {
		row := RepoResult{
			FullName:      repoFullName(repo),
			Private:       repo.Private,
			Fork:          repo.Fork,
			Archived:      repo.Archived,
			DefaultBranch: repo.DefaultBranch,
		}

		if reason := skipReason(repo, opts); reason != "" {
			row.Status = "skipped"
			row.SkipReason = reason
			sum.Repos = append(sum.Repos, row)
			sum.ReposSkipped++
			continue
		}
		if reason := ownerMismatch(repo, opts); reason != "" {
			row.Status = "skipped"
			row.SkipReason = reason
			sum.Repos = append(sum.Repos, row)
			sum.ReposSkipped++
			continue
		}
		sum.ReposEligible++

		if opts.Limit > 0 && scanned >= opts.Limit {
			row.Status = "skipped"
			row.SkipReason = "limit"
			sum.Repos = append(sum.Repos, row)
			sum.ReposSkipped++
			continue
		}

		owner, name := splitFullName(row.FullName)
		clonePath := filepath.Join(opts.CacheDir, "github", owner, name)
		outDir := filepath.Join(opts.OutDir, "repos", owner, name)
		row.ClonePath = clonePath
		row.OutDir = outDir

		cloneURL := repo.CloneURL
		if cloneURL == "" {
			cloneURL = "https://github.com/" + row.FullName + ".git"
		}

		sha, err := opts.Cloner.Ensure(ctx, cloneURL, clonePath, repo.DefaultBranch)
		if err != nil {
			row.Status = "failed"
			row.Error = err.Error()
			sum.Repos = append(sum.Repos, row)
			sum.ReposFailed++
			continue
		}
		row.CommitSHA = sha

		result, err := scanrun.Write(scanrun.Options{
			TargetPath:     clonePath,
			OutDir:         outDir,
			ScannerVersion: opts.ScannerVersion,
			RepoLabel:      row.FullName,
			Notes: []string{
				"GitHub ingest scan of a retained local clone.",
				"Crypto discovery MVP: Python, Java, TS/JS, Go, C# source + lockfile hints.",
				"Active surfaces: source and lockfile. Image and binary surfaces are unsupported stubs.",
			},
		})
		if err != nil {
			row.Status = "failed"
			row.Error = err.Error()
			sum.Repos = append(sum.Repos, row)
			sum.ReposFailed++
			continue
		}

		counts := countFindings(result.Findings)
		row.Status = "scanned"
		row.Findings = counts.total
		row.MigrationDebt = counts.debt
		row.InventoryNotes = counts.notes
		row.PQCAligned = counts.aligned
		row.OtherFindings = counts.other
		sum.Repos = append(sum.Repos, row)
		sum.ReposScanned++
		sum.Findings += counts.total
		sum.MigrationDebt += counts.debt
		sum.InventoryNotes += counts.notes
		sum.PQCAligned += counts.aligned
		sum.OtherFindings += counts.other
		scanned++
	}

	sum.FinishedAt = opts.Now()
	if err := writeSummary(opts.OutDir, sum); err != nil {
		return Summary{}, err
	}
	return sum, nil
}

func skipReason(repo githubapi.Repo, opts Options) string {
	if repo.Fork && !opts.IncludeForks {
		return "fork"
	}
	if repo.Archived && !opts.IncludeArchived {
		return "archived"
	}
	return ""
}

func ownerMismatch(repo githubapi.Repo, opts Options) string {
	owner, _ := splitFullName(repoFullName(repo))
	if owner == "" || owner == "unknown" {
		return ""
	}
	if !strings.EqualFold(owner, opts.Name) {
		return "owner"
	}
	return ""
}

func repoFullName(repo githubapi.Repo) string {
	if repo.FullName != "" {
		return repo.FullName
	}
	if repo.Owner.Login != "" && repo.Name != "" {
		return repo.Owner.Login + "/" + repo.Name
	}
	return repo.Name
}

func splitFullName(full string) (owner, name string) {
	parts := strings.SplitN(full, "/", 2)
	if len(parts) != 2 {
		return "unknown", full
	}
	return parts[0], parts[1]
}

type findingCounts struct {
	total, debt, notes, aligned, other int
}

func countFindings(findings []report.Finding) findingCounts {
	var c findingCounts
	c.total = len(findings)
	for _, f := range findings {
		switch f.ReadinessVerdict {
		case "not_pqc_ready":
			c.debt++
		case "informational":
			c.notes++
		case "pqc_ready":
			c.aligned++
		default:
			c.other++
		}
	}
	return c
}

func writeSummary(outDir string, sum Summary) error {
	jsonPath := filepath.Join(outDir, "inventory-summary.json")
	data, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(jsonPath, data, 0o644); err != nil {
		return err
	}
	txtPath := filepath.Join(outDir, "inventory-summary.txt")
	return os.WriteFile(txtPath, []byte(FormatSummary(sum)), 0o644)
}

// FormatSummary is the human aggregate printed by the CLI.
func FormatSummary(sum Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "QCBOM GitHub crypto inventory\n")
	fmt.Fprintf(&b, "  owner:          %s/%s\n", sum.OwnerKind, sum.Owner)
	fmt.Fprintf(&b, "  auth:           %s\n", sum.AuthSource)
	fmt.Fprintf(&b, "  listed:         %d\n", sum.ReposListed)
	fmt.Fprintf(&b, "  scanned:        %d\n", sum.ReposScanned)
	fmt.Fprintf(&b, "  skipped:        %d\n", sum.ReposSkipped)
	fmt.Fprintf(&b, "  failed:         %d\n", sum.ReposFailed)
	fmt.Fprintf(&b, "  findings:       %d\n", sum.Findings)
	fmt.Fprintf(&b, "  migration debt: %d\n", sum.MigrationDebt)
	fmt.Fprintf(&b, "  inventory notes: %d\n", sum.InventoryNotes)
	fmt.Fprintf(&b, "  clones:         %s\n", sum.CacheDir)
	fmt.Fprintf(&b, "  output:         %s\n\n", sum.OutDir)
	for _, r := range sum.Repos {
		switch r.Status {
		case "scanned":
			fmt.Fprintf(&b, "  [scanned] %s  findings=%d  migration_debt=%d  sha=%s\n", r.FullName, r.Findings, r.MigrationDebt, shortSHA(r.CommitSHA))
		case "skipped":
			fmt.Fprintf(&b, "  [skipped] %s  (%s)\n", r.FullName, r.SkipReason)
		default:
			fmt.Fprintf(&b, "  [failed]  %s  %s\n", r.FullName, r.Error)
		}
	}
	return b.String()
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
