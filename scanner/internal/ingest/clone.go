package ingest

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// GitCloner clones or refreshes a retained local copy of a repository.
type GitCloner struct {
	// Token is used only as a git HTTP extra header. Never logged.
	Token string
}

// Ensure makes dest a checkout of cloneURL at defaultBranch and returns HEAD SHA.
func (g GitCloner) Ensure(ctx context.Context, cloneURL, dest, defaultBranch string) (string, error) {
	if cloneURL == "" {
		return "", fmt.Errorf("empty clone url")
	}
	if dest == "" {
		return "", fmt.Errorf("empty clone dest")
	}

	gitDir := filepath.Join(dest, ".git")
	info, err := os.Stat(dest)
	switch {
	case err == nil && info.IsDir():
		if _, err := os.Stat(gitDir); err != nil {
			return "", fmt.Errorf("cache path %s exists and is not a git clone", dest)
		}
		if err := g.refresh(ctx, dest, defaultBranch); err != nil {
			return "", err
		}
	case err == nil:
		return "", fmt.Errorf("cache path %s exists and is not a directory", dest)
	case os.IsNotExist(err):
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return "", err
		}
		if err := g.clone(ctx, cloneURL, dest, defaultBranch); err != nil {
			return "", err
		}
	default:
		return "", err
	}

	sha, err := g.revParse(ctx, dest)
	if err != nil {
		return "", err
	}
	return sha, nil
}

func (g GitCloner) clone(ctx context.Context, cloneURL, dest, defaultBranch string) error {
	args := []string{"clone", "--quiet"}
	if defaultBranch != "" {
		args = append(args, "--branch", defaultBranch)
	}
	args = append(args, cloneURL, dest)
	if err := g.runGit(ctx, "", args...); err != nil {
		return fmt.Errorf("git clone: %w", err)
	}
	return nil
}

func (g GitCloner) refresh(ctx context.Context, dest, defaultBranch string) error {
	if err := g.runGit(ctx, dest, "fetch", "--quiet", "--prune", "origin"); err != nil {
		return fmt.Errorf("git fetch: %w", err)
	}
	branch := defaultBranch
	if branch == "" {
		branch = "HEAD"
	}
	if branch != "HEAD" {
		if err := g.runGit(ctx, dest, "checkout", "--quiet", "-B", branch, "origin/"+branch); err != nil {
			return fmt.Errorf("git checkout %s: %w", branch, err)
		}
		if err := g.runGit(ctx, dest, "reset", "--quiet", "--hard", "origin/"+branch); err != nil {
			return fmt.Errorf("git reset: %w", err)
		}
		return nil
	}
	if err := g.runGit(ctx, dest, "reset", "--quiet", "--hard", "origin/HEAD"); err != nil {
		return fmt.Errorf("git reset: %w", err)
	}
	return nil
}

func (g GitCloner) revParse(ctx context.Context, dest string) (string, error) {
	cmd := g.gitCmd(ctx, dest, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git rev-parse: %w", redactGitErr(err, g.Token))
	}
	return strings.TrimSpace(string(out)), nil
}

func (g GitCloner) runGit(ctx context.Context, dir string, args ...string) error {
	cmd := g.gitCmd(ctx, dir, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return redactGitErr(err, g.Token)
		}
		return fmt.Errorf("%s: %w", redact(msg, g.Token), redactGitErr(err, g.Token))
	}
	return nil
}

func (g GitCloner) gitCmd(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	env := os.Environ()
	env = append(env, "GIT_TERMINAL_PROMPT=0")
	if g.Token != "" {
		// GitHub's REST API accepts a Bearer token. Git HTTPS does not.
		// A clone needs HTTP Basic auth, with the token as the password.
		// Pass it through env config so argv never contains the token.
		// Local file:// clones ignore the HTTP header.
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0="+gitAuthHeader(g.Token),
		)
	}
	cmd.Env = env
	return cmd
}

// gitAuthHeader is the GitHub HTTPS credential for git clone and fetch.
// The REST API uses Bearer; git uses Basic with username x-access-token.
func gitAuthHeader(token string) string {
	raw := "x-access-token:" + token
	return "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

func redact(s, token string) string {
	if token == "" || s == "" {
		return s
	}
	s = strings.ReplaceAll(s, token, "[redacted]")
	encoded := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return strings.ReplaceAll(s, encoded, "[redacted]")
}

func redactGitErr(err error, token string) error {
	if err == nil {
		return nil
	}
	msg := redact(err.Error(), token)
	if msg == err.Error() {
		return err
	}
	return fmt.Errorf("%s", msg)
}
