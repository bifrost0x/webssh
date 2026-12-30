package servicemap

import (
	"path"
	"slices"
	"strings"
)

// traefikStatic are the start options of Traefik that decide what it
// serves.
type traefikStatic struct {
	docker      bool
	exposed     bool
	constraints bool
	defaultRule bool
	endpoint    string
	allowEmpty  bool
	fileName    string
	fileDir     string
	entry       map[string]string // address by entry point
	unknown     string            // why the options are not known, or empty
	others      []string          // providers the map does not read
}

// readStatic finds the options. Traefik takes them from a file, else from
// its command line, else from the environment, never from two of them.
// left are the paths that were found and not read.
func readStatic(c *container, files []file, left []string) traefikStatic {
	s := traefikStatic{exposed: true, entry: map[string]string{}}
	var options []string
	config := ""
	if c != nil {
		for _, o := range c.Options {
			if name, value, has := strings.Cut(*o, "="); strings.EqualFold(name, "--configfile") {
				if config = value; !has {
					// Its value is an argument of its own, which the program
					// does not send: it cannot tell it from a secret.
					s.unknown = "static_file"
					return s
				}
			} else {
				options = append(options, *o)
			}
		}
	}
	candidates := []string{"/etc/traefik/traefik.toml", "/etc/traefik/traefik.yaml", "/etc/traefik/traefik.yml", "/traefik.toml", "/traefik.yaml", "/traefik.yml"}
	if config != "" {
		candidates = []string{path.Clean(config)}
	}
	for _, name := range candidates {
		if slices.ContainsFunc(left, func(l string) bool {
			return l == name || strings.HasPrefix(name, strings.TrimSuffix(l, "/")+"/")
		}) {
			s.unknown = "static_file"
			return s
		}
		i := slices.IndexFunc(files, func(f file) bool { return f.path == name })
		if i < 0 {
			continue
		}
		if strings.HasSuffix(name, ".toml") {
			s.unknown = "toml"
			return s
		}
		v, err := parseYAML(files[i].text)
		if err != nil {
			s.unknown = "yaml"
			return s
		}
		s.fromFile(v)
		return s
	}
	switch {
	case config != "":
		s.unknown = "static_file"
	case len(options) > 0:
		s.fromOptions(options)
	case c != nil && len(c.EnvNames) > 0:
		s.unknown = "environment"
	case c == nil:
		s.unknown = "static_file"
	}
	if s.unknown == "" && !s.docker && s.fileName+s.fileDir == "" && len(s.others) == 0 {
		// Without a source of entries it would serve nothing: the options
		// are written in a way the map does not know.
		s.unknown = "static_file"
	}
	return s
}

func (s *traefikStatic) fromFile(v yamlValue) {
	for name, p := range v.get("providers").keys {
		switch name {
		case "docker":
			s.docker = true
			s.exposed = p.get("exposedbydefault").text != "false"
			s.constraints = p.get("constraints").text != ""
			s.defaultRule = p.get("defaultrule").text != ""
			s.endpoint = p.get("endpoint").text
			s.allowEmpty = p.get("allowemptyservices").text == "true"
		case "file":
			s.fileName, s.fileDir = p.get("filename").text, p.get("directory").text
		case "providersthrottleduration":
		default:
			s.others = append(s.others, clean(name, 40))
		}
	}
	for name, e := range v.get("entrypoints").keys {
		s.entry[name] = e.get("address").text
	}
	slices.Sort(s.others)
}

func (s *traefikStatic) fromOptions(options []string) {
	for _, o := range options {
		name, value, has := strings.Cut(o, "=")
		name = strings.ToLower(name)
		if !has && needsValue(name) {
			s.unknown = "static_file"
			continue
		}
		on := !has || strings.EqualFold(value, "true")
		if rest, ok := strings.CutPrefix(name, "--entrypoints."); ok {
			if entry, ok := strings.CutSuffix(rest, ".address"); ok {
				s.entry[entry] = value
			}
			continue
		}
		rest, ok := strings.CutPrefix(name, "--providers.")
		if !ok {
			continue
		}
		provider, option, _ := strings.Cut(rest, ".")
		switch provider {
		case "docker":
			s.docker = s.docker || option != "" || on
			switch option {
			case "exposedbydefault":
				s.exposed = on
			case "constraints":
				s.constraints = value != ""
			case "defaultrule":
				s.defaultRule = value != ""
			case "endpoint":
				s.endpoint = value
			case "allowemptyservices":
				s.allowEmpty = on
			}
		case "file":
			switch option {
			case "filename":
				s.fileName = value
			case "directory":
				s.fileDir = value
			}
		case "providersthrottleduration":
		default:
			if !slices.Contains(s.others, provider) {
				s.others = append(s.others, clean(provider, 40))
			}
		}
	}
	slices.Sort(s.others)
}

// needsValue names the options that mean nothing without a value. It then
// is the next argument, see readStatic.
func needsValue(name string) bool {
	switch name {
	case "--providers.docker.constraints", "--providers.docker.defaultrule", "--providers.docker.network", "--providers.docker.endpoint",
		"--providers.file.filename", "--providers.file.directory":
		return true
	}
	return strings.HasPrefix(name, "--entrypoints.") && strings.HasSuffix(name, ".address")
}
