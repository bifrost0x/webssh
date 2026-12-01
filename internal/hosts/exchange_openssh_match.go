package hosts

import "strings"

// hostMatchBudget bounds the pattern comparisons of one preview. A real
// configuration uses a small fraction of it; a crafted one with many
// backtracking patterns against long aliases would otherwise cost seconds
// of CPU per request. Once it is spent every remaining check answers "may
// apply", which can only block rows, never import more.
const hostMatchBudget = 1 << 22

// hostPatterns prepares the patterns of a Host line for matchList.
// OpenSSH matches the alias and the patterns as written, case-sensitive.
// A pattern that includes is lowercased and matched against the lowercased
// alias, which can only include more hosts and so block more; a negated
// one keeps its case, because folding it could exclude a host OpenSSH does
// not exclude ("Host * !PROD" applies to prod).
func hostPatterns(args []string) []string {
	patterns := make([]string, len(args))
	for i, arg := range args {
		if strings.HasPrefix(arg, "!") {
			patterns[i] = arg
		} else {
			patterns[i] = asciiLower(arg)
		}
	}
	return patterns
}

// hostMatcher decides which skipped blocks may apply to an imported alias.
type hostMatcher struct {
	budget int
}

func newHostMatcher() *hostMatcher {
	return &hostMatcher{budget: hostMatchBudget}
}

// mayApply reports whether a skipped block can apply to alias. Settings
// outside a Host block apply to every host, and a Match condition is not
// evaluated, so it may apply to any.
func (m *hostMatcher) mayApply(s openSSHSection, alias string) bool {
	if s.kind != sectionHost {
		return true
	}
	return m.matchList(alias, s.patterns)
}

// matchList is OpenSSH's pattern list for a Host line: a negated pattern
// that matches excludes the host, otherwise any matching pattern includes
// it. patterns come from hostPatterns.
func (m *hostMatcher) matchList(host string, patterns []string) bool {
	lower := asciiLower(host)
	matched := false
	for _, pattern := range patterns {
		negated := strings.HasPrefix(pattern, "!")
		subject := lower
		if negated {
			subject = host
		}
		hit, ok := m.glob(strings.TrimPrefix(pattern, "!"), subject)
		if !ok {
			return true
		}
		if !hit {
			continue
		}
		if negated {
			return false
		}
		matched = true
	}
	return matched
}

// glob matches * (any run) and ? (one character) like OpenSSH's
// match_pattern. host is an import alias and therefore ASCII, so bytes are
// characters; a non-ASCII byte of the pattern never matches. ok is false
// when the budget ran out before an answer.
func (m *hostMatcher) glob(pattern, host string) (hit, ok bool) {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(host) {
		if m.budget--; m.budget < 0 {
			return false, false
		}
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == host[si]):
			pi++
			si++
		case pi < len(pattern) && pattern[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false, true
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern), true
}
