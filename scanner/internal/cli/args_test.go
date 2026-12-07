package cli

import "testing"

func TestParsePathAndOutOrders(t *testing.T) {
	cases := []struct {
		args []string
		path string
		out  string
	}{
		{[]string{"/tmp/repo"}, "/tmp/repo", "out"},
		{[]string{"/tmp/repo", "--out", "artifacts"}, "/tmp/repo", "artifacts"},
		{[]string{"--out", "artifacts", "/tmp/repo"}, "/tmp/repo", "artifacts"},
		{[]string{"--out=artifacts", "/tmp/repo"}, "/tmp/repo", "artifacts"},
		{[]string{"-o", "artifacts", "/tmp/repo"}, "/tmp/repo", "artifacts"},
	}
	for _, tc := range cases {
		path, out, err := parsePathAndOut(tc.args)
		if err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if path != tc.path || out != tc.out {
			t.Fatalf("%v: got path=%s out=%s", tc.args, path, out)
		}
	}
}
