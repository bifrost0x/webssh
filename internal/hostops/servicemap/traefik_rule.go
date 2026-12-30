package servicemap

import "strings"

// ruleMatch is one way a Traefik rule matches: a domain and path with or
// without further conditions.
type ruleMatch struct {
	hosts, paths []string
	other        bool
}

// maxMatches bounds the combinations of one rule.
const maxMatches = 64

// parseRule reads the matchers and operators of a Traefik rule. ok is
// false for a rule it does not understand as a whole.
func parseRule(rule string) ([]ruleMatch, bool) {
	p := &ruleParser{src: rule}
	m, ok := p.or(0)
	p.space()
	if !ok || p.pos != len(p.src) || len(m) == 0 {
		return nil, false
	}
	return m, true
}

type ruleParser struct {
	src string
	pos int
}

func (p *ruleParser) space() {
	for p.pos < len(p.src) && strings.IndexByte(" \t\r\n", p.src[p.pos]) >= 0 {
		p.pos++
	}
}

func (p *ruleParser) take(token string) bool {
	p.space()
	if strings.HasPrefix(p.src[p.pos:], token) {
		p.pos += len(token)
		return true
	}
	return false
}

func (p *ruleParser) or(depth int) ([]ruleMatch, bool) {
	out, ok := p.and(depth)
	for ok && p.take("||") {
		var next []ruleMatch
		if next, ok = p.and(depth); ok {
			out = append(out, next...)
		}
		ok = ok && len(out) <= maxMatches
	}
	return out, ok
}

func (p *ruleParser) and(depth int) ([]ruleMatch, bool) {
	out, ok := p.unary(depth)
	for ok && p.take("&&") {
		var next []ruleMatch
		if next, ok = p.unary(depth); !ok {
			break
		}
		var both []ruleMatch
		for _, a := range out {
			for _, b := range next {
				if len(both) >= maxMatches {
					return nil, false
				}
				both = append(both, join(a, b))
			}
		}
		out = both
	}
	return out, ok
}

// join combines two conditions. Two hosts or two paths at once narrow
// each other in a way the map does not show.
func join(a, b ruleMatch) ruleMatch {
	m := ruleMatch{hosts: a.hosts, paths: a.paths, other: a.other || b.other}
	if len(b.hosts) > 0 {
		m.other = m.other || len(a.hosts) > 0
		m.hosts = b.hosts
	}
	if len(b.paths) > 0 {
		m.other = m.other || len(a.paths) > 0
		m.paths = b.paths
	}
	return m
}

func (p *ruleParser) unary(depth int) ([]ruleMatch, bool) {
	if depth > maxNesting {
		return nil, false
	}
	if p.take("!") {
		_, ok := p.unary(depth + 1)
		return []ruleMatch{{other: true}}, ok
	}
	if p.take("(") {
		m, ok := p.or(depth + 1)
		return m, ok && p.take(")")
	}
	p.space()
	start := p.pos
	for p.pos < len(p.src) && (p.src[p.pos] >= 'a' && p.src[p.pos] <= 'z' || p.src[p.pos] >= 'A' && p.src[p.pos] <= 'Z') {
		p.pos++
	}
	name := strings.ToLower(p.src[start:p.pos])
	if name == "" || !p.take("(") {
		return nil, false
	}
	var args []string
	for !p.take(")") {
		p.space()
		if p.pos >= len(p.src) {
			return nil, false
		}
		q := p.src[p.pos]
		if q != '`' && q != '"' && q != '\'' {
			return nil, false
		}
		end := strings.IndexByte(p.src[p.pos+1:], q)
		if end < 0 {
			return nil, false
		}
		args = append(args, p.src[p.pos+1:p.pos+1+end])
		p.pos += end + 2
		p.take(",")
	}
	switch name {
	case "host":
		for i := range args {
			args[i] = strings.ToLower(args[i])
		}
		return []ruleMatch{{hosts: args}}, len(args) > 0
	case "hostregexp":
		for i := range args {
			args[i] = "~ " + args[i]
		}
		return []ruleMatch{{hosts: args}}, len(args) > 0
	case "path":
		for i := range args {
			args[i] = exact + args[i]
		}
		return []ruleMatch{{paths: args}}, len(args) > 0
	case "pathprefix":
		return []ruleMatch{{paths: args}}, len(args) > 0
	case "pathregexp":
		for i := range args {
			args[i] = "~ " + args[i]
		}
		return []ruleMatch{{paths: args}}, len(args) > 0
	case "hostsni", "hostsniregexp":
		return nil, false
	}
	return []ruleMatch{{other: true}}, true
}
