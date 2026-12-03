package legacy

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// pythonCompactJSON encodes a flat list of strings and integers as
// json.dumps(values, separators=(",", ":")).
func pythonCompactJSON(values ...any) (string, error) {
	parts := make([]string, len(values))
	for i, v := range values {
		switch v := v.(type) {
		case string:
			parts[i] = pyjson.Quote(v)
		case int64:
			parts[i] = strconv.FormatInt(v, 10)
		default:
			return "", fmt.Errorf("legacy: cannot encode %T", v)
		}
	}
	return "[" + strings.Join(parts, ",") + "]", nil
}
