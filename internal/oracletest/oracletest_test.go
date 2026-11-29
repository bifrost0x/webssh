package oracletest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// helperEnv names the scenario TestHelper runs in a child process.
const helperEnv = "ORACLETEST_HELPER"

type answer struct {
	Values []string          `json:"values"`
	Byname map[string]string `json:"byname"`
	Empty  []string          `json:"empty"`
}

// recording writes a recording with one answer to "request" under "case".
func recording(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "rec.json")
	doc := `{
  "oracle": {"python": "CPython 0.0", "recorder": "test", "source": "0000000 (test)"},
  "cases": {
    "case": {
      "request_sha256": "` + requestDigest(t, "request") + `",
      "answer": {"values": ["a", "b"], "byname": null, "empty": []}
    }
  }
}
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReplay(t *testing.T) {
	rec := Open(t, recording(t, t.TempDir()))
	if h := rec.Header(); h.Python != "CPython 0.0" || h.Source != "0000000 (test)" || h.Recorder != "test" {
		t.Fatalf("header %+v", h)
	}
	got := Answer[answer](t, rec, "case", "request")
	if len(got.Values) != 2 || got.Byname != nil || got.Empty == nil {
		t.Fatalf("replayed %+v; nil and empty must survive", got)
	}
}

// TestHelper runs one failure scenario in a child process.
func TestHelper(t *testing.T) {
	scenario := os.Getenv(helperEnv)
	if scenario == "" {
		t.Skip("helper process of TestFailures")
	}
	dir := os.Getenv("ORACLETEST_DIR")
	path := filepath.Join(dir, "rec.json")
	switch scenario {
	case "missing":
		Open(t, filepath.Join(dir, "none.json"))
	case "header":
		bare := filepath.Join(dir, "bare.json")
		if err := os.WriteFile(bare, []byte(`{"oracle": {"python": "", "source": "", "recorder": ""}, "cases": {}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		Open(t, bare)
	case "request":
		Answer[answer](t, Open(t, path), "case", "another request")
	case "key":
		Answer[answer](t, Open(t, path), "another key", "request")
	}
	t.Log("scenario passed")
}

func TestFailures(t *testing.T) {
	dir := t.TempDir()
	recording(t, dir)
	for _, tc := range []struct{ scenario, want string }{
		{"missing", "no such file"},
		{"header", "has no Python version or source"},
		{"request", "differs from the recorded one"},
		{"key", "has no answer"},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHelper$", "-test.count=1", "-test.v") // #nosec G204 -- the test binary itself
			cmd.Env = append(os.Environ(), helperEnv+"="+tc.scenario, "ORACLETEST_DIR="+dir)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), tc.want) || strings.Contains(string(out), "--- SKIP") {
				t.Fatalf("want a failure with %q, got %v:\n%s", tc.want, err, out)
			}
		})
	}
}
