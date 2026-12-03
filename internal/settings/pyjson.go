package settings

import (
	"encoding/json/jsontext"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// pageJSON is the Jinja filter tojson of the Python release: json.dumps
// with sorted keys, the separators ", " and ": ", ASCII only, and <, >,
// & and ' as \u escapes. A float that overflows and nesting beyond 64
// levels are errors: the callers pass validated values only and fail
// closed.
var pageJSON = pyjson.DumpOptions{SortKeys: true, HTMLSafe: true, NoInfinity: true, MaxDepth: 64}

// PythonJSON encodes a JSON value as tojson writes it into a page. Pages
// and end-to-end tests read these blocks as text, so the bytes must
// match. Numbers are written as Python writes the int or float
// json.loads makes of them.
func PythonJSON(v jsontext.Value) (string, error) {
	return pyjson.Dump(v, pageJSON)
}
