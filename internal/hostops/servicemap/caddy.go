package servicemap

import (
	"net"
	"path"
	"slices"
	"strings"
)

// caddyNode is one line of a Caddyfile with its block.
type caddyNode struct {
	words []string
	block []caddyNode
	file  string
	line  int
}

type caddyParser struct {
	files       map[string]string
	roots, left []string
	work        *budget
	notes       []Note
	stack       []string // snippets and files being filled in
	parsed      map[string][]caddyNode
	pulled      int
}

func (p *caddyParser) note(code, at string) {
	n := Note{Code: code, At: clean(at, 200)}
	if len(p.notes) < 50 && !slices.Contains(p.notes, n) {
		p.notes = append(p.notes, n)
	}
}

// caddyLine is one line of tokens; open and close mark a brace at its end
// and a line of only "}".
type caddyLine struct {
	words       []string
	open, close bool
	line        int
}

// caddyLines splits a Caddyfile into lines of words. A backslash at the
// end continues a line, quotes and backquotes may span lines, "<<" starts
// a heredoc.
func caddyLines(src string) ([]caddyLine, bool) {
	var out []caddyLine
	line := 1
	cur := caddyLine{line: 1}
	flush := func() {
		if n := len(cur.words); n > 0 {
			switch {
			case n == 1 && cur.words[0] == "}":
				cur.close, cur.words = true, nil
			case cur.words[n-1] == "{":
				cur.open, cur.words = true, cur.words[:n-1]
			}
			out = append(out, cur)
		}
		cur = caddyLine{line: line}
	}
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == '\n':
			line++
			i++
			flush()
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\\' && i+1 < len(src) && src[i+1] == '\n':
			line++
			i += 2
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '`':
			j := i + 1
			var b strings.Builder
			for ; j < len(src) && src[j] != c; j++ {
				if c == '"' && src[j] == '\\' && j+1 < len(src) && src[j+1] == '"' {
					j++
				}
				if src[j] == '\n' {
					line++
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return nil, false
			}
			cur.words = append(cur.words, b.String())
			i = j + 1
		default:
			j := i
			for j < len(src) && strings.IndexByte(" \t\r\n", src[j]) < 0 {
				j++
			}
			word := src[i:j]
			if mark, ok := strings.CutPrefix(word, "<<"); ok && mark != "" {
				end := strings.Index(src[j:], "\n")
				for end >= 0 {
					rest := src[j+end+1:]
					stop := strings.IndexByte(rest, '\n')
					text := rest
					if stop >= 0 {
						text = rest[:stop]
					}
					line++
					end += 1 + len(text)
					if t := strings.TrimSpace(text); t == mark {
						break
					}
					if stop < 0 {
						return nil, false
					}
				}
				if end < 0 {
					return nil, false
				}
				i = j + end
				continue
			}
			cur.words = append(cur.words, word)
			i = j
		}
		if len(out) > maxDirectives {
			return nil, false
		}
	}
	flush()
	return out, true
}

// parse reads one file into nested nodes, once however often it is imported.
func (p *caddyParser) parse(name string) []caddyNode {
	if nodes, known := p.parsed[name]; known {
		return nodes
	}
	if p.parsed == nil {
		p.parsed = map[string][]caddyNode{}
	}
	p.parsed[name] = nil
	if !p.work.spend(len(p.files[name])) {
		p.note("too_large", name)
		return nil
	}
	if lines, ok := caddyLines(p.files[name]); ok {
		pos := 0
		if nodes, ok := caddyBlock(lines, &pos, name, 0); ok {
			p.parsed[name] = nodes
			return nodes
		}
	}
	p.note("syntax", name)
	return nil
}

func caddyBlock(lines []caddyLine, pos *int, name string, depth int) ([]caddyNode, bool) {
	var out []caddyNode
	if depth > maxNesting {
		return nil, false
	}
	for *pos < len(lines) {
		l := lines[*pos]
		*pos++
		if l.close {
			return out, depth > 0
		}
		n := caddyNode{words: l.words, file: name, line: l.line}
		if l.open {
			inner, ok := caddyBlock(lines, pos, name, depth+1)
			if !ok {
				return nil, false
			}
			n.block = append([]caddyNode{}, inner...)
		}
		out = append(out, n)
	}
	return out, depth == 0
}

// importCost is what copying one line of an import takes at least. It
// keeps the memory of a tree that imports itself many times over small.
const importCost = 100

// imports replaces import lines by snippets and files.
func (p *caddyParser) imports(nodes []caddyNode, snippets map[string][]caddyNode) []caddyNode {
	var out []caddyNode
	for _, n := range nodes {
		if !p.work.spend(importCost) {
			p.note("too_large", n.file)
			return out
		}
		if len(n.words) < 2 || n.words[0] != "import" {
			if n.block != nil {
				n.block = append([]caddyNode{}, p.imports(n.block, snippets)...)
			}
			out = append(out, n)
			continue
		}
		if p.pulled++; p.pulled > maxIncludes || len(n.words[1]) > maxVarText {
			p.note("too_large", n.file)
			return out
		}
		what, args := n.words[1], n.words[2:]
		if s, ok := snippets[what]; ok {
			out = append(out, p.fill("("+what+")", s, args, snippets)...)
			continue
		}
		pattern := what
		if !path.IsAbs(pattern) {
			pattern = path.Join(path.Dir(n.file), pattern)
		}
		pattern = path.Clean(pattern)
		names := matching(p.files, pattern, p.work)
		if gap := unread(pattern, names, p.roots, p.left, p.work); gap != "" {
			p.note("include", gap)
		}
		if p.work.over() {
			p.note("too_large", n.file)
			return out
		}
		for _, name := range names {
			if name != n.file {
				out = append(out, p.fill(name, p.parse(name), args, snippets)...)
			}
		}
	}
	return out
}

// fill gives the content of one import. One that leads back to itself is
// an error to Caddy too.
func (p *caddyParser) fill(what string, nodes []caddyNode, args []string, snippets map[string][]caddyNode) []caddyNode {
	if slices.Contains(p.stack, what) || len(p.stack) >= maxIncludeDepth {
		p.note("include_loop", what)
		return nil
	}
	p.stack = append(p.stack, what)
	defer func() { p.stack = p.stack[:len(p.stack)-1] }()
	if len(args) > 0 {
		var pairs []string
		longest := 0
		for k, a := range args[:min(len(args), maxListen)] {
			longest = max(longest, len(a))
			pairs = append(pairs, "{args["+itoa(k)+"]}", a, "{args."+itoa(k)+"}", a)
		}
		nodes = p.replace(nodes, strings.NewReplacer(pairs...), longest)
	}
	return p.imports(nodes, snippets)
}

// replace fills {args[0]} (and the older {args.0}) of an import; none of
// the values is longer than longest.
func (p *caddyParser) replace(nodes []caddyNode, args *strings.Replacer, longest int) []caddyNode {
	out := make([]caddyNode, 0, len(nodes))
	for _, n := range nodes {
		if !p.work.spend(importCost + len(n.words)) {
			p.note("too_large", n.file)
			return out
		}
		words := slices.Clone(n.words)
		for j, w := range words {
			if places := strings.Count(w, "{args"); places > 0 {
				if !p.work.spend(len(w) + places*longest) {
					p.note("too_large", n.file)
					return out
				}
				words[j] = args.Replace(w)
			}
		}
		n.words = words
		if n.block != nil {
			n.block = append([]caddyNode{}, p.replace(n.block, args, longest)...)
		}
		out = append(out, n)
	}
	return out
}

// caddySite is one address of a site.
type caddySite struct {
	host string
	tls  bool
	port int
}

// caddyAddress reads "example.org", "http://a.example:8080" or ":80".
func caddyAddress(s string) (caddySite, string, bool) {
	scheme, rest, found := strings.Cut(s, "://")
	if !found {
		scheme, rest = "", s
	}
	rest, tail, hasPath := strings.Cut(rest, "/")
	out := caddySite{host: strings.ToLower(rest), port: 443, tls: true}
	if host, port, err := net.SplitHostPort(rest); err == nil {
		out.host = strings.ToLower(host)
		if out.port = atoi(port); out.port <= 0 {
			return out, "", false
		}
		out.tls = scheme == "https" || scheme == "" && host != "" && out.port != 80
	} else if out.host == "" {
		return out, "", false
	}
	if scheme == "http" {
		out.tls = false
		if out.port == 443 {
			out.port = 80
		}
	}
	shown := ""
	if hasPath && tail != "" {
		shown = "/" + tail
	}
	host := strings.TrimPrefix(out.host, "*.")
	return out, shown, out.host == "" || validHost(host)
}
