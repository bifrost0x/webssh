package hosts

import (
	"fmt"
	"strings"
)

// openSSHIgnorable are keywords that only tune a connection. Leaving them
// out never changes which server is reached, as which account or with
// which credentials, and never runs anything, so a host that uses them can
// still be imported; the preview says they are not imported.
var openSSHIgnorable = map[string]bool{
	"addkeystoagent": true, "batchmode": true, "checkhostip": true, "compression": true,
	"connectionattempts": true, "connecttimeout": true, "controlmaster": true,
	"controlpath": true, "controlpersist": true, "escapechar": true, "forwardagent": true,
	"forwardx11": true, "forwardx11timeout": true, "forwardx11trusted": true,
	"globalknownhostsfile": true, "hashknownhosts": true, "identitiesonly": true,
	"ipqos": true, "loglevel": true, "requesttty": true, "sendenv": true,
	"serveralivecountmax": true, "serveraliveinterval": true, "stricthostkeychecking": true,
	"tcpkeepalive": true, "updatehostkeys": true, "usekeychain": true,
	"userknownhostsfile": true, "visualhostkey": true,
}

type openSSHSectionKind int

const (
	sectionGlobal openSSHSectionKind = iota // settings before the first Host or Match
	sectionHost
	sectionMatch
)

type openSSHDirective struct {
	line    int
	keyword string // as written, for messages
	lower   string
	args    []string
}

// openSSHSection is the text of one block: everything between a Host or
// Match line and the next one.
type openSSHSection struct {
	kind       openSSHSectionKind
	line       int
	args       []string
	directives []openSSHDirective
}

// scanOpenSSH splits the configuration into its blocks without
// interpreting them.
func scanOpenSSH(lines []string) ([]openSSHSection, error) {
	sections := []openSSHSection{{kind: sectionGlobal}}
	for index, line := range lines {
		number := index + 1
		parts, err := shlexSplit(line)
		if err != nil {
			return nil, exchangeError(fmt.Sprintf("Invalid quoting on line %d.", number))
		}
		if len(parts) == 0 {
			continue
		}
		// OpenSSH permits both "Keyword value" and "Keyword=value".
		keyword, rest := parts[0], parts[1:]
		if k, v, found := strings.Cut(keyword, "="); found {
			keyword, rest = k, append([]string{v}, rest...)
		} else if len(rest) > 0 && rest[0] == "=" {
			rest = rest[1:]
		}
		switch lower := asciiLower(keyword); lower {
		case "host":
			sections = append(sections, openSSHSection{kind: sectionHost, line: number, args: rest})
		case "match":
			sections = append(sections, openSSHSection{kind: sectionMatch, line: number, args: rest})
		default:
			last := &sections[len(sections)-1]
			last.directives = append(last.directives, openSSHDirective{line: number, keyword: keyword, lower: lower, args: rest})
		}
	}
	return sections, nil
}

// literal reports a Host block whose names are all plain aliases.
func (s openSSHSection) literal() bool {
	if s.kind != sectionHost || len(s.args) == 0 {
		return false
	}
	for _, alias := range s.args {
		if !exchangeAlias.MatchString(alias) {
			return false
		}
	}
	return true
}

// values reads the supported keywords of a literal block (the first value
// wins, as in OpenSSH) and returns the warnings that block its rows and
// those that only inform.
func (s openSSHSection) values() (values record, blocking, notes []string) {
	for _, d := range s.directives {
		field, supported := openSSHFields[d.lower]
		switch {
		case d.lower == "identityfile":
			values.set("requires_key", jsonTrue)
		case supported && len(d.args) == 1:
			if values.has(field) {
				continue
			}
			value := jsonString(d.args[0])
			switch {
			case field == "port":
				port, ok := pyIntText(d.args[0])
				if !ok {
					port = jsonInt(0)
				}
				value = port
			case field == "jump_alias" && asciiLower(d.args[0]) == "none":
				value = jsonString("")
			}
			values.set(field, value)
		case supported:
			blocking = append(blocking, fmt.Sprintf("Line %d: %s needs exactly one value.", d.line, shortText(d.keyword)))
		case openSSHIgnorable[d.lower]:
			notes = append(notes, fmt.Sprintf("Line %d: %s is not imported.", d.line, shortText(d.keyword)))
		default:
			blocking = append(blocking, fmt.Sprintf("Line %d: %s is not supported.", d.line, shortText(d.keyword)))
		}
	}
	return values, blocking, notes
}

// changesHosts reports a skipped block with a keyword that matters for
// the hosts it applies to.
func (s openSSHSection) changesHosts() bool {
	for _, d := range s.directives {
		if !openSSHIgnorable[d.lower] {
			return true
		}
	}
	return false
}

// mayApply reports whether a skipped block can apply to alias. Settings
// outside a Host block apply to every host, and a Match condition is not
// evaluated, so it may apply to any.
func (s openSSHSection) mayApply(alias string) bool {
	if s.kind != sectionHost {
		return true
	}
	return matchHostPatterns(asciiLower(alias), s.args)
}

func (s openSSHSection) label() string {
	if s.kind == sectionMatch {
		return shortText(strings.TrimSpace("Match " + strings.Join(s.args, " ")))
	}
	return shortText(strings.TrimSpace("Host " + strings.Join(s.args, " ")))
}

// skippedWarning names a block the import does not read; "" for an empty
// global section.
func (s openSSHSection) skippedWarning() string {
	switch {
	case s.kind == sectionGlobal && len(s.directives) == 0:
		return ""
	case s.kind == sectionGlobal:
		return fmt.Sprintf("Line %d: settings outside a Host block were skipped.", s.directives[0].line)
	case s.kind == sectionMatch:
		return fmt.Sprintf("Line %d: %s was skipped because Match blocks are not imported.", s.line, s.label())
	case len(s.args) == 0:
		return fmt.Sprintf("Line %d: Host without a name was skipped.", s.line)
	case !strings.ContainsAny(strings.Join(s.args, ""), "*?!"):
		return fmt.Sprintf("Line %d: %s was skipped because the name is not supported.", s.line, s.label())
	}
	return fmt.Sprintf("Line %d: %s was skipped because patterns are not imported.", s.line, s.label())
}

func (s openSSHSection) appliesWarning() string {
	if s.kind == sectionGlobal {
		return fmt.Sprintf("Line %d: settings outside a Host block may change this host and are not imported.", s.directives[0].line)
	}
	return fmt.Sprintf("Line %d: %s may change this host and is not imported.", s.line, s.label())
}

// matchHostPatterns is OpenSSH's pattern list for a Host line: a negated
// pattern that matches excludes the host, otherwise any matching pattern
// includes it. Matching ignores case, which can only include more hosts.
func matchHostPatterns(host string, patterns []string) bool {
	matched := false
	for _, pattern := range patterns {
		negated := strings.HasPrefix(pattern, "!")
		if !globMatch(asciiLower(strings.TrimPrefix(pattern, "!")), host) {
			continue
		}
		if negated {
			return false
		}
		matched = true
	}
	return matched
}

// globMatch matches * (any run) and ? (one character) like OpenSSH's
// match_pattern.
func globMatch(pattern, s string) bool {
	p, str := []rune(pattern), []rune(s)
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(str) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == str[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// shortText keeps text from the file short enough for a message.
func shortText(s string) string {
	const limit = 80
	if r := []rune(s); len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return s
}
