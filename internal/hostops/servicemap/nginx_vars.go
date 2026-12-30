package servicemap

import (
	"slices"
	"strings"
)

// vars are the variables set on the way to a directive. A variable set
// twice or in a condition has no known value.
type vars map[string]*string

func (v vars) with(block []directive) vars {
	if !slices.ContainsFunc(block, func(d directive) bool { return d.name == "set" || d.name == "if" }) {
		return v
	}
	out := make(vars, len(v)+4)
	for k, x := range v {
		out[k] = x
	}
	seen := map[string]bool{}
	for _, d := range block {
		if d.name != "set" || len(d.args) != 2 {
			continue
		}
		name := strings.TrimPrefix(d.args[0], "$")
		if seen[name] || len(out) >= maxVars {
			// A name without a value is as unknown as no name.
			if _, known := out[name]; known {
				out[name] = nil
			}
			continue
		}
		seen[name] = true
		if value, ok := expandVars(d.args[1], out); ok {
			out[name] = &value
		} else {
			out[name] = nil
		}
	}
	for _, d := range block {
		if d.name == "if" {
			for _, s := range d.block {
				if s.name == "set" && len(s.args) == 2 {
					out[strings.TrimPrefix(s.args[0], "$")] = nil
				}
			}
		}
	}
	return out
}

// pathVars only ever continue the path of a target.
var pathVars = map[string]bool{"request_uri": true, "uri": true, "is_args": true, "args": true, "query_string": true}

// expandVars replaces known variables. Path variables end the text: what
// follows belongs to the path. ok is false for an unknown variable.
func expandVars(s string, v vars) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '$' {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i + 1
		braces := j < len(s) && s[j] == '{'
		if braces {
			j++
		}
		start := j
		for j < len(s) && (s[j] == '_' || s[j] >= '0' && s[j] <= '9' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z') {
			j++
		}
		name := s[start:j]
		if braces {
			j++
		}
		if pathVars[name] {
			if t := b.String(); strings.Contains(t, "://") {
				return strings.TrimSuffix(t, "/") + "/", true
			}
			return "", false
		}
		value := v[name]
		if value == nil {
			return "", false
		}
		if b.Len()+len(*value) > maxVarText {
			return "", false
		}
		b.WriteString(*value)
		i = j
	}
	return b.String(), true
}
