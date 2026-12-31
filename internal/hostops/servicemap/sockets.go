package servicemap

import (
	"slices"
	"strings"
)

// socketFiles are the Unix sockets of the host: the program that listens
// on each, as far as it is known, and the services that own a directory
// below /run.
type socketFiles struct {
	listening map[string]string
	dirs      map[string][]string
}

func runPath(p string) string {
	if rest, ok := strings.CutPrefix(p, "/var/run/"); ok {
		return "/run/" + rest
	}
	return p
}

func parseSockets(s *section) socketFiles {
	out := socketFiles{listening: map[string]string{}, dirs: map[string][]string{}}
	if s == nil {
		return out
	}
	for _, line := range s.lines[:min(len(s.lines), maxSockets)] {
		f := strings.Fields(line)
		switch {
		// The number after the path shows that it holds no space.
		case len(f) >= 7 && f[0] == "ss" && strings.HasPrefix(f[5], "/") && isNumber(f[6]):
			name := ""
			if _, rest, ok := strings.Cut(line, `(("`); ok {
				name, _, _ = strings.Cut(rest, `"`)
			}
			file := runPath(f[5])
			name = clean(name, 32)
			// Two programs at one path: which of them answers is not known.
			if other, twice := out.listening[file]; twice && other != name {
				name = ""
			}
			out.listening[file] = name
		case len(f) >= 3 && f[0] == "run":
			unit := unitName(f[1])
			for _, dir := range f[2:min(len(f), 34)] {
				// Two owners already mean that none is named.
				if unit != "" && len(out.dirs[dir]) < 2 && !slices.Contains(out.dirs[dir], unit) {
					out.dirs[dir] = append(out.dirs[dir], unit)
				}
			}
		}
	}
	return out
}

// owner is the service whose directory holds the socket at path: the one
// of the innermost directory, when it has only one.
func (s socketFiles) owner(path string) string {
	rest, ok := strings.CutPrefix(path, "/run/")
	for ok {
		i := strings.LastIndexByte(rest, '/')
		if i < 0 {
			break
		}
		rest = rest[:i]
		if units := s.dirs[rest]; len(units) > 0 {
			if len(units) == 1 {
				return units[0]
			}
			return ""
		}
	}
	return ""
}
