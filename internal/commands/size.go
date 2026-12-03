package commands

import (
	"encoding/json/jsontext"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// The byte limits of app/command_storage_policy.py measure the store files
// as Python writes them: json.dumps(document, indent=2) with ASCII
// escapes. The commands store is a list, the sets store an object with
// schema_version and command_sets; both count together against the
// combined limit.

// storeDump is json.dumps(document, indent=2). Numbers keep their
// stored text; Python re-renders floats, which may differ by a few bytes.
var storeDump = pyjson.DumpOptions{Indent: 2, RawNumbers: true}

// dumpSize is the length of json.dumps(v, indent=2). v is strict JSON
// built by this package, which Dump encodes without error.
func dumpSize(v jsontext.Value) int64 {
	s, _ := pyjson.Dump(v, storeDump)
	return int64(len(s))
}

// commandsDocSize is the size of commands.json for these records.
func commandsDocSize(records []jsontext.Value) int64 {
	return dumpSize(pyjson.Array(records))
}

// setsDocSize is the size of command_sets.json for these records.
func setsDocSize(records []jsontext.Value) int64 {
	return dumpSize(setsDocument(records))
}

// setsDocument is the stored form of command_sets.json.
func setsDocument(records []jsontext.Value) jsontext.Value {
	return pyjson.Object([]pyjson.Member{
		{Name: "schema_version", Value: jsontext.Value("2")},
		{Name: "command_sets", Value: pyjson.Array(records)},
	})
}
