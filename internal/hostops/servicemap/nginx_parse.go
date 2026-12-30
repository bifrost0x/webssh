package servicemap

import (
	"path"
	"slices"
	"strings"
)

// directive is one nginx directive with its block.
type directive struct {
	name  string
	args  []string
	block []directive
	file  string
	line  int
}

// Limits of the nginx reader.
const (
	maxDirectives   = 50000
	maxNesting      = 24
	maxIncludeDepth = 12
)

// nginxTree reads configuration files that include each other.
type nginxTree struct {
	files   map[string]string
	roots   []string          // directories whose files were listed; an empty pattern there is no gap
	left    []string          // what was not read of them
	prefix  string            // directory relative includes start from
	builtin map[string]string // files of an image, by the end of their path
	work    *budget
	notes   []Note
	count   int
	stack   []string
	parsed  map[string]parsedFile
	globs   map[string][]string
	pulled  int
}

type parsedFile struct {
	list []directive
	ok   bool
}

// read parses a file once, however often it is included.
func (t *nginxTree) read(name string) parsedFile {
	if f, known := t.parsed[name]; known {
		return f
	}
	var f parsedFile
	if t.work.spend(len(t.files[name])) {
		p := &nginxParser{src: t.files[name], file: name, line: 1}
		f.list, f.ok = p.block(0)
		f.ok = f.ok && p.done()
	}
	if t.parsed == nil {
		t.parsed = map[string]parsedFile{}
	}
	t.parsed[name] = f
	return f
}

func (t *nginxTree) note(code, at string) {
	n := Note{Code: code, At: clean(at, 200)}
	if len(t.notes) < 50 && !slices.Contains(t.notes, n) {
		t.notes = append(t.notes, n)
	}
}

// load parses a file and everything it includes.
func (t *nginxTree) load(name string) []directive {
	if len(t.stack) >= maxIncludeDepth || slices.Contains(t.stack, name) {
		t.note("include_loop", name)
		return nil
	}
	t.stack = append(t.stack, name)
	defer func() { t.stack = t.stack[:len(t.stack)-1] }()
	f := t.read(name)
	if !f.ok {
		// nginx refuses such a file as a whole and keeps the old state.
		t.note("syntax", name)
		return nil
	}
	return t.expand(f.list)
}

func (t *nginxTree) expand(list []directive) []directive {
	var out []directive
	for _, d := range list {
		if t.count++; t.count > maxDirectives {
			t.note("too_large", d.file)
			return out
		}
		if d.name == "include" && len(d.args) == 1 {
			out = append(out, t.include(d)...)
			continue
		}
		if d.block != nil {
			d.block = append([]directive{}, t.expand(d.block)...)
		}
		out = append(out, d)
	}
	return out
}

func (t *nginxTree) include(d directive) []directive {
	pattern := d.args[0]
	if t.pulled++; t.pulled > maxNginxIncludes || len(pattern) > maxVarText {
		t.note("too_large", d.file)
		return nil
	}
	for suffix, text := range t.builtin {
		if strings.HasSuffix(pattern, suffix) {
			p := &nginxParser{src: text, file: d.file, line: d.line, fixed: true}
			list, _ := p.block(0)
			return list
		}
	}
	if !path.IsAbs(pattern) {
		pattern = path.Join(t.prefix, pattern)
	}
	pattern = path.Clean(pattern)
	names, known := t.globs[pattern]
	if !known {
		names = matching(t.files, pattern, t.work)
		if t.globs == nil {
			t.globs = map[string][]string{}
		}
		t.globs[pattern] = names
		if gap := unread(pattern, names, t.roots, t.left, t.work); gap != "" && !harmlessInclude(pattern) {
			t.note("include", gap)
		}
		if t.work.over() {
			t.note("too_large", d.file)
			return nil
		}
	}
	var out []directive
	for _, name := range names {
		out = append(out, t.load(name)...)
	}
	return out
}

// compareCost is the work of comparing one name with a pattern.
func compareCost(pattern string) int { return 1 + len(pattern)/8 }

// matching lists the files a pattern stands for.
func matching(files map[string]string, pattern string, work *budget) []string {
	var names []string
	for name := range files {
		if !work.spend(compareCost(pattern)) {
			break
		}
		if ok, err := path.Match(pattern, name); ok && err == nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// unread names what a pattern stands for beyond the names that were read:
// a file or directory that was left out, or the pattern itself where
// nobody looked. It is empty where nothing is missing.
func unread(pattern string, names, roots, left []string, work *budget) string {
	dir := path.Dir(pattern)
	for _, l := range left {
		if !work.spend(2 * compareCost(pattern)) {
			return ""
		}
		whole, isDir := strings.CutSuffix(l, "/")
		// A link the program did not follow may be a directory as well.
		if !isDir && (l == dir || strings.HasPrefix(dir, l+"/")) {
			return l
		}
		if isDir {
			if ok, err := path.Match(dir, whole); ok && err == nil || strings.HasPrefix(pattern, l) {
				return l
			}
		} else if ok, err := path.Match(pattern, l); ok && err == nil {
			return l
		}
	}
	if len(names) > 0 {
		return ""
	}
	listed := slices.ContainsFunc(roots, func(r string) bool { return r == "/" || dir == r || strings.HasPrefix(dir, r+"/") })
	if listed && strings.ContainsAny(pattern, "*?[") {
		return ""
	}
	return pattern
}

// harmlessInclude names files of the distributions that hold no routes.
func harmlessInclude(p string) bool {
	switch path.Base(p) {
	case "mime.types", "fastcgi_params", "fastcgi.conf", "uwsgi_params", "scgi_params", "proxy_params":
		return true
	}
	return strings.HasPrefix(p, "/usr/share/nginx/modules/") || strings.HasPrefix(p, "/usr/lib/nginx/modules/") ||
		strings.HasPrefix(p, "/etc/nginx/modules/")
}

// nginxParser reads one file.
type nginxParser struct {
	src   string
	pos   int
	file  string
	line  int
	fixed bool // every directive counts as the line of the include
	n     int
}

func (p *nginxParser) done() bool { return p.pos >= len(p.src) }

func (p *nginxParser) next() byte {
	c := p.src[p.pos]
	p.pos++
	if c == '\n' && !p.fixed {
		p.line++
	}
	return c
}

func (p *nginxParser) space() {
	for !p.done() {
		switch c := p.src[p.pos]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			p.next()
		case c == '#':
			for !p.done() && p.src[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

// word reads one argument with quotes and escapes; ok is false when none
// starts here.
func (p *nginxParser) word() (string, bool) {
	p.space()
	if p.done() || strings.IndexByte(";{}", p.src[p.pos]) >= 0 {
		return "", false
	}
	var b strings.Builder
	if q := p.src[p.pos]; q == '"' || q == '\'' {
		p.next()
		for !p.done() {
			c := p.next()
			if c == q {
				return b.String(), true
			}
			if c == '\\' && !p.done() && (p.src[p.pos] == q || p.src[p.pos] == '\\') {
				c = p.next()
			}
			b.WriteByte(c)
		}
		return "", false
	}
	for !p.done() {
		c := p.src[p.pos]
		if c == '$' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '{' {
			end := strings.IndexByte(p.src[p.pos:], '}')
			if end < 0 {
				return "", false
			}
			b.WriteString(p.src[p.pos : p.pos+end+1])
			p.pos += end + 1
			continue
		}
		if strings.IndexByte(" \t\r\n;{", c) >= 0 {
			break
		}
		p.next()
		if c == '\\' && !p.done() {
			b.WriteByte(c)
			c = p.next()
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

// block reads directives up to the closing brace or the end of the file.
func (p *nginxParser) block(depth int) ([]directive, bool) {
	list := []directive{}
	for {
		p.space()
		if p.done() {
			return list, depth == 0
		}
		if p.src[p.pos] == '}' {
			if depth == 0 {
				return nil, false
			}
			p.next()
			return list, true
		}
		if p.n++; p.n > maxDirectives || depth > maxNesting {
			return nil, false
		}
		d := directive{file: p.file, line: p.line}
		for {
			w, ok := p.word()
			if !ok {
				break
			}
			if d.name == "" {
				d.name = strings.ToLower(w)
			} else {
				d.args = append(d.args, w)
			}
		}
		if p.done() || d.name == "" {
			return nil, false
		}
		switch p.next() {
		case ';':
		case '{':
			if strings.HasSuffix(d.name, "_by_lua_block") {
				if !p.skipLua() {
					return nil, false
				}
				break
			}
			inner, ok := p.block(depth + 1)
			if !ok {
				return nil, false
			}
			d.block = inner
		default:
			return nil, false
		}
		list = append(list, d)
	}
}

// skipLua passes over a block of code by its braces.
func (p *nginxParser) skipLua() bool {
	for depth := 1; !p.done(); {
		switch c := p.next(); c {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return true
			}
		case '"', '\'':
			for !p.done() {
				if d := p.next(); d == '\\' && !p.done() {
					p.next()
				} else if d == c {
					break
				}
			}
		}
	}
	return false
}
