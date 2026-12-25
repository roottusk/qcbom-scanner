package cli

import "testing"

func TestParseIngestArgs(t *testing.T) {
	got, err := parseIngestArgs([]string{"--org", "acme", "--limit", "3", "--out", "artifacts"})
	if err != nil {
		t.Fatal(err)
	}
	if got.kind != "org" || got.name != "acme" || got.limit != 3 || got.outDir != "artifacts" {
		t.Fatalf("%+v", got)
	}

	got, err = parseIngestArgs([]string{"--user=roottusk", "--include-forks", "--cache", "clones"})
	if err != nil {
		t.Fatal(err)
	}
	if got.kind != "user" || got.name != "roottusk" || !got.includeForks || got.cacheDir != "clones" {
		t.Fatalf("%+v", got)
	}

	if _, err := parseIngestArgs([]string{"--org", "acme", "--user", "bob"}); err == nil {
		t.Fatal("expected mutual exclusion error")
	}
	if _, err := parseIngestArgs(nil); err == nil {
		t.Fatal("expected missing org/user error")
	}
}
