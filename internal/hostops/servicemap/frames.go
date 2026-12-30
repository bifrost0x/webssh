package servicemap

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// section is the content of one source as the program sent it.
type section struct {
	status  Status
	lines   []string
	count   int // records the program announced, -1 without
	files   []file
	denied  []string
	skipped bool
	// roots are the directories whose files were listed, left the files and
	// directories (with a final slash) in them that were not read.
	roots, left []string
}

// named adds a name to one of the lists of s; more than the program sends
// make the section incomplete.
func (s *section) named(list []string, name string) []string {
	if len(list) >= maxNames {
		s.skipped = true
		return list
	}
	return append(list, name)
}

// file is one configuration file by its path in the web server.
type file struct {
	path string
	text string
}

// report is the output of the program, split into its sections.
type report struct {
	sections map[string]*section
	order    []string
	complete bool
	usable   bool // the host has the tools the program needs
}

const mapMarker = "@webssh-map 1"

// maxLine bounds one line; a longer one makes its section incomplete.
const maxLine = 256 << 10

// parseReport splits the output. Lines with "|" are content of the host,
// lines with "@" come from the program, so content cannot end a section or
// start another. A section without its end stays truncated.
func parseReport(out string) (report, bool) {
	r := report{sections: map[string]*section{}}
	started := false
	var name string
	var cur *section
	var open *file
	var body strings.Builder
	for line := range strings.SplitSeq(out, "\n") {
		if !started {
			// A login banner or a profile may print first.
			started = line == mapMarker
			continue
		}
		if line == "" {
			continue
		}
		if content, ok := strings.CutPrefix(line, "|"); ok {
			switch {
			case cur == nil:
			case len(content) > maxLine || !utf8.ValidString(content) || strings.IndexByte(content, 0) >= 0:
				cur.skipped = true
			case open != nil:
				body.WriteString(content)
				body.WriteByte('\n')
			default:
				cur.lines = append(cur.lines, content)
			}
			continue
		}
		verb, rest, _ := strings.Cut(line, " ")
		switch verb {
		case "@begin":
			name, open = rest, nil
			cur = r.sections[name]
			if cur == nil {
				cur = &section{count: -1}
				r.sections[name] = cur
				r.order = append(r.order, name)
			}
			cur.status = StatusTruncated
		case "@end":
			i := strings.LastIndexByte(rest, ' ')
			if i < 0 {
				continue
			}
			ended, status := rest[:i], Status(rest[i+1:])
			if ended == "map" {
				r.complete, r.usable = status == StatusOK, status != StatusUnsupported
				return r, true
			}
			if cur != nil && ended == name {
				cur.status = known(status)
			}
			cur, open = nil, nil
		case "@count":
			if cur != nil {
				cur.count = atoi(rest)
			}
		case "@file":
			if cur != nil && shownPath(rest) {
				open = &file{path: rest}
				body.Reset()
			}
		case "@eof":
			if cur != nil && open != nil {
				open.text = body.String()
				if len(cur.files) < maxNames {
					cur.files = append(cur.files, *open)
				} else {
					cur.skipped = true
				}
			}
			open = nil
		case "@denied":
			if cur != nil {
				cur.denied = cur.named(cur.denied, clean(rest, 200))
			}
		case "@root":
			if cur != nil && shownPath(rest) {
				cur.roots = cur.named(cur.roots, rest)
			}
		case "@left":
			if cur != nil && shownPath(rest) {
				cur.left = cur.named(cur.left, rest)
			}
		case "@skip":
			if cur != nil {
				cur.skipped = true
			}
		}
	}
	r.usable = started
	return r, started
}

func known(s Status) Status {
	switch s {
	case StatusOK, StatusDenied, StatusUnsupported, StatusTruncated, StatusTimeout, StatusAbsent, StatusAsleep:
		return s
	}
	return StatusTruncated
}

func shownPath(p string) bool {
	return strings.HasPrefix(p, "/") && len(p) <= 1024 && !strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

// atoi reads a small decimal number, -1 for anything else.
func atoi(s string) int {
	if s == "" || len(s) > 9 {
		return -1
	}
	n := 0
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return -1
		}
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// clean makes remote text safe to show: control, formatting and bidi
// characters become "?", and the text is cut to limit runes.
func clean(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n++; n > limit {
			b.WriteRune('…')
			break
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
	}
	return b.String()
}
