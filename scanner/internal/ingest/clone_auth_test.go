package ingest

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitAuthHeaderUsesBasicNotBearer(t *testing.T) {
	const token = "test-token-should-never-appear"
	header := gitAuthHeader(token)
	if strings.Contains(header, "Bearer") || strings.Contains(header, token) {
		t.Fatal("git auth header must not use Bearer or the raw token")
	}
	const prefix = "Authorization: Basic "
	if !strings.HasPrefix(header, prefix) {
		t.Fatalf("header=%q", header)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != "x-access-token:"+token {
		t.Fatalf("decoded credential form is wrong")
	}
}

func TestGitCmdSendsBasicHeaderAndKeepsTokenOffArgv(t *testing.T) {
	const token = "test-token-should-never-appear"
	cmd := GitCloner{Token: token}.gitCmd(context.Background(), "", "clone", "https://github.com/example/repo.git", "dest")
	joined := strings.Join(cmd.Args, " ")
	if strings.Contains(joined, token) {
		t.Fatal("token leaked onto git argv")
	}
	var header string
	for _, env := range cmd.Env {
		if strings.HasPrefix(env, "GIT_CONFIG_VALUE_0=") {
			header = strings.TrimPrefix(env, "GIT_CONFIG_VALUE_0=")
		}
		if strings.Contains(env, "Bearer "+token) {
			t.Fatal("git env used a Bearer token")
		}
	}
	if header != gitAuthHeader(token) {
		t.Fatalf("git extra header was not the Basic credential")
	}
}

func TestGitCloneSendsBasicAuthToHTTPRemote(t *testing.T) {
	const token = "test-token-should-never-appear"
	src := makeLocalGitRepo(t, fixtureRepo(t, "clean-nocrrypto"))
	bare := filepath.Join(t.TempDir(), "remote.git")
	cmd := exec.Command("git", "clone", "--quiet", "--bare", src, bare)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bare clone: %v\n%s", err, out)
	}

	var sawBasic, sawBearer bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			sawBearer = true
		}
		if auth == gitAuthHeader(token)[len("Authorization: "):] {
			sawBasic = true
			http.Error(w, "stop after auth check", http.StatusUnauthorized)
			return
		}
		http.Error(w, "missing git basic auth", http.StatusUnauthorized)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "clone")
	_, err := GitCloner{Token: token}.Ensure(context.Background(), srv.URL+"/repo.git", dest, "")
	if err == nil {
		t.Fatal("expected the probe server to reject the clone after the auth check")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("clone error leaked the token")
	}
	if sawBearer {
		t.Fatal("clone sent a Bearer token; GitHub git HTTPS rejects that form")
	}
	if !sawBasic {
		t.Fatal("clone did not send GitHub Basic auth")
	}
	_ = os.RemoveAll(dest)
}
