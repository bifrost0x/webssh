package commands

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/bifrost0x/webssh/internal/oracletest"
)

// The embedded templates are app/resources/commands/system_commands.json
// of the Python release, byte for byte; its digest is recorded in
// testdata/python_system_commands.json.
func TestSystemCommandsEqualPythonResource(t *testing.T) {
	t.Parallel()
	type resource struct {
		SHA256 string `json:"sha256"`
		Size   int    `json:"size"`
	}
	rec := oracletest.Open(t, "testdata/python_system_commands.json")
	const name = "app/resources/commands/system_commands.json"
	python := oracletest.Answer[resource](t, rec, name, name)
	sum := sha256.Sum256(systemCommandsJSON)
	if got := hex.EncodeToString(sum[:]); got != python.SHA256 || len(systemCommandsJSON) != python.Size {
		t.Fatalf("internal/commands/system_commands.json (%s, %d bytes) differs from %s of the Python release (%s, %d bytes)",
			got, len(systemCommandsJSON), name, python.SHA256, python.Size)
	}
	items, err := systemCommands()
	if err != nil || len(items) != 312 {
		t.Fatalf("%d templates, %v", len(items), err)
	}
	for _, it := range items {
		if !validStoredCommand(it) {
			t.Fatalf("template %s is not a valid command", it)
		}
	}
}
