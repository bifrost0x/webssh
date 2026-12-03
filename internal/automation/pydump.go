package automation

import (
	"encoding/json/jsontext"
	"strings"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// The json.dumps calls of the Python release: the stores with indent=2,
// digest() with sorted keys and compact separators, the export with the
// defaults.
var (
	storeDump  = pyjson.DumpOptions{Indent: 2}
	digestDump = pyjson.DumpOptions{SortKeys: true, Compact: true}
	exportDump = pyjson.DumpOptions{}
)

// pyDump writes v as json.dumps does with the options. v is strict JSON
// read with pyjson.Load or built by this package, which Dump encodes
// without error under these options.
func pyDump(v jsontext.Value, o pyjson.DumpOptions) string {
	s, _ := pyjson.Dump(v, o)
	return s
}

func unquote(v jsontext.Value) (string, bool) {
	dec := jsontext.NewDecoder(strings.NewReader(string(v)))
	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '"' {
		return "", false
	}
	return tok.String(), true
}
