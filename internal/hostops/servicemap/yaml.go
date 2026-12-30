package servicemap

import (
	"errors"
	"strings"
)

// The dynamic and static files of Traefik are YAML. This reads the part
// of YAML they are written in: nested mappings and lists by indentation,
// plain and quoted scalars, one-line flow lists and mappings, literal
// blocks and comments. Anything else (anchors, tags, several documents,
// templates) is an error, so a file is read as it is meant or not at all.

var errYAML = errors.New("unsupported YAML")

// yamlValue is a scalar, a list or a mapping with lower-case keys, as
// Traefik compares them.
type yamlValue struct {
	text string
	list []yamlValue
	keys map[string]yamlValue
	line int
}

func (v yamlValue) get(path ...string) yamlValue {
	for _, k := range path {
		v = v.keys[k]
	}
	return v
}

type yamlLine struct {
	indent, line int
	text         string
}

type yamlReader struct {
	lines []yamlLine
	pos   int
}

func parseYAML(src string) (yamlValue, error) {
	r := &yamlReader{}
	for i, raw := range strings.Split(src, "\n") {
		raw = strings.TrimRight(raw, " \r")
		text := strings.TrimLeft(raw, " ")
		if text == "" || text[0] == '#' || i == 0 && text == "---" {
			continue
		}
		if strings.Contains(text, "\t") && strings.TrimLeft(text, "\t") != text || text == "---" || text == "..." || strings.HasPrefix(text, "%") || strings.HasPrefix(text, "{{") {
			return yamlValue{}, errYAML
		}
		r.lines = append(r.lines, yamlLine{len(raw) - len(text), i + 1, text})
	}
	if len(r.lines) == 0 {
		return yamlValue{}, nil
	}
	if len(r.lines) > maxDirectives {
		return yamlValue{}, errYAML
	}
	v, err := r.node(r.lines[0].indent, 0)
	if err == nil && r.pos != len(r.lines) {
		err = errYAML
	}
	return v, err
}

func (r *yamlReader) node(indent, depth int) (yamlValue, error) {
	if depth > maxNesting {
		return yamlValue{}, errYAML
	}
	first := r.lines[r.pos]
	v := yamlValue{line: first.line}
	if first.text == "-" || strings.HasPrefix(first.text, "- ") {
		for r.pos < len(r.lines) && r.lines[r.pos].indent == indent {
			l := r.lines[r.pos]
			if l.text != "-" && !strings.HasPrefix(l.text, "- ") {
				break
			}
			rest := strings.TrimLeft(l.text[1:], " ")
			if rest == "" || rest[0] == '#' {
				r.pos++
				if r.pos >= len(r.lines) || r.lines[r.pos].indent <= indent {
					v.list = append(v.list, yamlValue{line: l.line})
					continue
				}
				item, err := r.node(r.lines[r.pos].indent, depth+1)
				if err != nil {
					return v, err
				}
				v.list = append(v.list, item)
				continue
			}
			if _, _, ok := yamlKey(rest); ok || strings.HasPrefix(rest, "- ") {
				// The item starts on the line of its dash.
				r.lines[r.pos] = yamlLine{indent + len(l.text) - len(rest), l.line, rest}
				item, err := r.node(r.lines[r.pos].indent, depth+1)
				if err != nil {
					return v, err
				}
				v.list = append(v.list, item)
				continue
			}
			item, err := yamlScalar(rest, l.line)
			if err != nil {
				return v, err
			}
			v.list = append(v.list, item)
			r.pos++
		}
		return v, r.level(indent)
	}
	v.keys = map[string]yamlValue{}
	for r.pos < len(r.lines) && r.lines[r.pos].indent == indent {
		l := r.lines[r.pos]
		key, rest, ok := yamlKey(l.text)
		if !ok {
			return v, errYAML
		}
		if _, twice := v.keys[key]; twice {
			return v, errYAML
		}
		r.pos++
		value := yamlValue{line: l.line}
		var err error
		switch {
		case rest == "|" || rest == ">" || rest == "|-" || rest == ">-" || rest == "|+" || rest == ">+":
			var text []string
			for r.pos < len(r.lines) && r.lines[r.pos].indent > indent {
				text = append(text, r.lines[r.pos].text)
				r.pos++
			}
			sep := "\n"
			if rest[0] == '>' {
				sep = " "
			}
			value.text = strings.Join(text, sep)
		case rest != "":
			value, err = yamlScalar(rest, l.line)
		case r.pos < len(r.lines) && (r.lines[r.pos].indent > indent || r.lines[r.pos].indent == indent && strings.HasPrefix(r.lines[r.pos].text, "-")):
			value, err = r.node(r.lines[r.pos].indent, depth+1)
			value.line = l.line
		}
		if err != nil {
			return v, err
		}
		v.keys[key] = value
	}
	return v, r.level(indent)
}

// level refuses a line that is indented deeper than its neighbours.
func (r *yamlReader) level(indent int) error {
	if r.pos < len(r.lines) && r.lines[r.pos].indent > indent {
		return errYAML
	}
	return nil
}

// yamlKey splits "key: value". The key is returned in lower case.
func yamlKey(s string) (key, rest string, ok bool) {
	if s == "" {
		return "", "", false
	}
	if q := s[0]; q == '"' || q == '\'' {
		end := strings.IndexByte(s[1:], q)
		if end < 0 || !strings.HasPrefix(s[end+2:], ":") {
			return "", "", false
		}
		key, rest = s[1:end+1], s[end+3:]
	} else {
		if strings.IndexByte("[{&*!?@`|>%", q) >= 0 {
			return "", "", false
		}
		i := strings.Index(s, ": ")
		if i < 0 {
			if !strings.HasSuffix(s, ":") {
				return "", "", false
			}
			i = len(s) - 1
		}
		if strings.Contains(s[:i], " #") {
			return "", "", false
		}
		key, rest = strings.TrimRight(s[:i], " "), s[i+1:]
	}
	rest = strings.TrimLeft(rest, " ")
	if strings.HasPrefix(rest, "#") {
		rest = ""
	}
	return strings.ToLower(key), rest, key != ""
}

// yamlScalar reads a value on one line.
func yamlScalar(s string, line int) (yamlValue, error) {
	v := yamlValue{line: line}
	switch s[0] {
	case '&', '*', '!', '@', '`', '%', '|', '>':
		return v, errYAML
	case '"', '\'':
		text, rest, ok := yamlQuoted(s)
		if rest = strings.TrimLeft(rest, " "); !ok || rest != "" && rest[0] != '#' {
			return v, errYAML
		}
		v.text = text
		return v, nil
	case '[', '{':
		return yamlFlow(s, line)
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	v.text = strings.TrimSpace(s)
	return v, nil
}

func yamlQuoted(s string) (text, rest string, ok bool) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == q && q == '\'' && i+1 < len(s) && s[i+1] == q:
			i++
			b.WriteByte(q)
		case s[i] == q:
			return b.String(), s[i+1:], true
		case s[i] == '\\' && q == '"':
			if i++; i >= len(s) || s[i] != '"' && s[i] != '\\' && s[i] != '/' {
				return "", "", false
			}
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return "", "", false
}

// yamlFlow reads "[a, b]" and "{a: b}" without nesting.
func yamlFlow(s string, line int) (yamlValue, error) {
	v := yamlValue{line: line}
	closing := byte(']')
	if s[0] == '{' {
		closing, v.keys = '}', map[string]yamlValue{}
	}
	rest := strings.TrimLeft(s[1:], " ")
	for rest != "" && rest[0] != closing {
		var item yamlValue
		key := ""
		if closing == '}' {
			i := strings.IndexByte(rest, ':')
			if i <= 0 {
				return v, errYAML
			}
			key, rest = strings.ToLower(strings.Trim(rest[:i], `"' `)), strings.TrimLeft(rest[i+1:], " ")
			if rest == "" {
				return v, errYAML
			}
		}
		if rest[0] == '"' || rest[0] == '\'' {
			text, tail, ok := yamlQuoted(rest)
			if !ok {
				return v, errYAML
			}
			item.text, rest = text, tail
		} else {
			i := strings.IndexAny(rest, ",]}[{")
			if i < 0 || rest[i] == '[' || rest[i] == '{' {
				return v, errYAML
			}
			item.text, rest = strings.TrimSpace(rest[:i]), rest[i:]
		}
		item.line = line
		if key != "" {
			v.keys[key] = item
		} else {
			v.list = append(v.list, item)
		}
		rest = strings.TrimLeft(rest, " ")
		if strings.HasPrefix(rest, ",") {
			rest = strings.TrimLeft(rest[1:], " ")
		} else if rest == "" || rest[0] != closing {
			return v, errYAML
		}
	}
	if rest == "" {
		return v, errYAML
	}
	if tail := strings.TrimLeft(rest[1:], " "); tail != "" && tail[0] != '#' {
		return v, errYAML
	}
	return v, nil
}
