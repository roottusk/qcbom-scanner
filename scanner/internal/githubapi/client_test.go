package githubapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListReposPaginatesAndSendsAuthWithoutLeakingToken(t *testing.T) {
	const token = "test-token-should-never-appear"
	var sawAuth bool
	var pages int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		if r.Header.Get("Authorization") == "Bearer "+token {
			sawAuth = true
		}
		if !strings.HasPrefix(r.URL.Path, "/orgs/acme/repos") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("type") != "all" {
			t.Errorf("org list type=%s", r.URL.Query().Get("type"))
		}
		page := r.URL.Query().Get("page")
		var repos []Repo
		if page == "" || page == "1" {
			repos = []Repo{{Name: "one", FullName: "acme/one", CloneURL: "https://github.com/acme/one.git"}}
			w.Header().Set("Link", `<`+srvURL(r)+`/orgs/acme/repos?per_page=100&type=all&page=2>; rel="next"`)
		} else {
			repos = []Repo{{Name: "two", FullName: "acme/two", CloneURL: "https://github.com/acme/two.git", Fork: true}}
		}
		_ = json.NewEncoder(w).Encode(repos)
	}))
	defer srv.Close()

	c := New(token)
	c.BaseURL = srv.URL
	c.HTTPClient = srv.Client()

	got, err := c.ListRepos(context.Background(), KindOrg, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if !sawAuth {
		t.Fatal("expected Authorization header")
	}
	if pages != 2 {
		t.Fatalf("pages=%d", pages)
	}
	if len(got) != 2 || got[0].FullName != "acme/one" || !got[1].Fork {
		t.Fatalf("repos=%+v", got)
	}
}

func TestListUserRepos(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/users/roottusk/repos" {
			t.Errorf("path=%s", r.URL.Path)
		}
		if r.URL.Query().Get("type") != "owner" {
			t.Errorf("user list type=%s", r.URL.Query().Get("type"))
		}
		_ = json.NewEncoder(w).Encode([]Repo{{Name: "qcbom-scanner", FullName: "roottusk/qcbom-scanner"}})
	}))
	defer srv.Close()

	c := New("")
	c.BaseURL = srv.URL
	c.HTTPClient = srv.Client()
	got, err := c.ListRepos(context.Background(), KindUser, "roottusk")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "qcbom-scanner" {
		t.Fatalf("got=%+v", got)
	}
}

func TestAPIErrorRedactsToken(t *testing.T) {
	const token = "super-secret-token-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"denied for token super-secret-token-value"}`))
	}))
	defer srv.Close()

	c := New(token)
	c.BaseURL = srv.URL
	c.HTTPClient = srv.Client()
	_, err := c.ListRepos(context.Background(), KindOrg, "acme")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("token leaked in error: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("expected redaction, got %v", err)
	}
}

func TestInvalidOwnerName(t *testing.T) {
	c := New("")
	_, err := c.ListRepos(context.Background(), KindUser, "not a user")
	if err == nil {
		t.Fatal("expected invalid name error")
	}
}

func srvURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
