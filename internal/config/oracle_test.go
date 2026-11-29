package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The differential tests of this package compare it with the Python
// release: its answers for fixed sets of inputs are recorded under
// testdata, one JSON value per line.
func readJSONLines[T any](t testing.TB, name string) []T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	for line := range bytes.Lines(data) {
		var item T
		if err := json.Unmarshal(line, &item); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, item)
	}
	return out
}

func canonicalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		return "<" + err.Error() + ">"
	}
	b, _ = json.Marshal(x)
	return string(b)
}
