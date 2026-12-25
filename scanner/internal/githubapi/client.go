// Package githubapi lists GitHub org/user repositories over the REST API.
//
// Auth is optional: GITHUB_TOKEN, GH_TOKEN, or a token already available to
// the local `gh` CLI. Tokens are used as request headers only and are never
// printed. Unauthenticated listing still works for public repos (rate-limited).
package githubapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultBaseURL = "https://api.github.com"
	userAgent      = "qcbom-scanner"
	perPage        = 100
)

// Kind is the GitHub account type we list.
type Kind string

const (
	KindOrg  Kind = "org"
	KindUser Kind = "user"
)

// Repo is the subset of GitHub repository metadata ingest needs.
type Repo struct {
	Name          string `json:"name"`
	FullName      string `json:"full_name"`
	CloneURL      string `json:"clone_url"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Fork          bool   `json:"fork"`
	Archived      bool   `json:"archived"`
	Owner         struct {
		Login string `json:"login"`
	} `json:"owner"`
}

// Client talks to the GitHub REST API.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// New returns a client. Token may be empty for public listing.
func New(token string) *Client {
	return &Client{
		BaseURL: defaultBaseURL,
		Token:   strings.TrimSpace(token),
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// ResolveToken finds a local GitHub token without printing it.
// Order: GITHUB_TOKEN, GH_TOKEN, then `gh auth token` if gh is logged in.
// source is a non-secret label: env name, "gh", or "none".
func ResolveToken() (token, source string) {
	if v := strings.TrimSpace(os.Getenv("GITHUB_TOKEN")); v != "" {
		return v, "GITHUB_TOKEN"
	}
	if v := strings.TrimSpace(os.Getenv("GH_TOKEN")); v != "" {
		return v, "GH_TOKEN"
	}
	cmd := exec.Command("gh", "auth", "token")
	out, err := cmd.Output()
	if err != nil {
		return "", "none"
	}
	v := strings.TrimSpace(string(out))
	if v == "" {
		return "", "none"
	}
	return v, "gh"
}

// ListRepos returns repositories for an org or user, following pagination.
func (c *Client) ListRepos(ctx context.Context, kind Kind, name string) ([]Repo, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("github %s name is empty", kind)
	}
	if !validOwnerName(name) {
		return nil, fmt.Errorf("invalid github %s name %q", kind, name)
	}

	base := strings.TrimRight(c.BaseURL, "/")
	var path string
	switch kind {
	case KindOrg:
		path = "/orgs/" + url.PathEscape(name) + "/repos"
	case KindUser:
		path = "/users/" + url.PathEscape(name) + "/repos"
	default:
		return nil, fmt.Errorf("unknown github account kind %q", kind)
	}

	// Org type=all includes private org repos when the token allows.
	// User type=owner lists repos owned by that account (not collaborator/member repos).
	repoType := "all"
	if kind == KindUser {
		repoType = "owner"
	}
	next := base + path + "?per_page=" + fmt.Sprintf("%d", perPage) + "&type=" + repoType
	var all []Repo
	for next != "" {
		page, link, err := c.getRepoPage(ctx, next)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		next = nextPageURL(link)
	}
	return all, nil
}

func (c *Client) getRepoPage(ctx context.Context, rawURL string) ([]Repo, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("github api request failed: %w", redactErr(err, c.Token))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", fmt.Errorf("read github api response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, "", apiError(resp.StatusCode, body, c.Token)
	}

	var repos []Repo
	if err := json.Unmarshal(body, &repos); err != nil {
		return nil, "", fmt.Errorf("parse github repo list: %w", err)
	}
	return repos, resp.Header.Get("Link"), nil
}

func apiError(status int, body []byte, token string) error {
	msg := strings.TrimSpace(string(body))
	if len(msg) > 300 {
		msg = msg[:300]
	}
	msg = redact(msg, token)

	switch status {
	case http.StatusUnauthorized:
		return fmt.Errorf("github api unauthorized (status 401); set GITHUB_TOKEN or run gh auth login for private repos")
	case http.StatusForbidden:
		if strings.Contains(strings.ToLower(msg), "rate limit") {
			return fmt.Errorf("github api rate limited (status 403); set GITHUB_TOKEN or run gh auth login")
		}
		return fmt.Errorf("github api forbidden (status 403): %s", msg)
	case http.StatusNotFound:
		return fmt.Errorf("github api not found (status 404); check the org/user name and token access")
	default:
		return fmt.Errorf("github api status %d: %s", status, msg)
	}
}

func nextPageURL(linkHeader string) string {
	// Link: <https://api.github.com/...&page=2>; rel="next", <...>; rel="last"
	for _, part := range strings.Split(linkHeader, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return part[start+1 : end]
		}
	}
	return ""
}

func validOwnerName(name string) bool {
	if name == "" || len(name) > 39 {
		return false
	}
	for i, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
		if !ok {
			return false
		}
		if r == '-' && (i == 0 || i == len(name)-1) {
			return false
		}
	}
	return true
}

func redact(s, token string) string {
	if token == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "[redacted]")
}

func redactErr(err error, token string) error {
	if err == nil {
		return nil
	}
	msg := redact(err.Error(), token)
	if msg == err.Error() {
		return err
	}
	return fmt.Errorf("%s", msg)
}
