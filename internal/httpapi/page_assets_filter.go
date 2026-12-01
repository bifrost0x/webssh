package httpapi

import (
	"path"
	"strings"
)

// Everything indexed is served without sign-in. The index therefore takes
// only the kinds of files the frontend loads, plus the license notices of
// the bundled third-party assets, and leaves out anything else a working
// copy may hold under static/ (notes, agent files, data directories). The
// staging script and .dockerignore apply the same rules to the build
// input; this check also covers devfs builds, which read static/ directly.

// servableDirs are directory names that never hold frontend assets.
var servableDirs = map[string]bool{
	"data": true, "instance": true, "plans": true, "reviews": true,
	"node_modules": true, "__pycache__": true,
}

// servableMarkdown are the Markdown license notices that ship next to
// vendored assets (see THIRD-PARTY-NOTICES).
var servableMarkdown = []string{
	"vendor/UI-FONTS.md",
	"vendor/terminal-fonts/README.md",
	"vendor/terminal-fonts/licenses/*.md",
	"vendor/terminal-fonts/licenses/*/*.md",
	"icons/*/LICENSE.md",
}

// servableJSON are the JSON files the frontend or the notices use.
var servableJSON = []string{
	"i18n/commands/*.json",
	"icons/*/provenance.json",
	"vendor/terminal-fonts/manifest.json",
}

// servable reports whether the file name, relative to static/, belongs in
// the asset index.
func servable(name string) bool {
	dir, base := path.Split(name)
	for seg := range strings.SplitSeq(strings.TrimSuffix(dir, "/"), "/") {
		if servableDirs[seg] || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	if strings.HasPrefix(base, ".") {
		return false
	}
	ext := path.Ext(base)
	switch ext {
	case "":
		return strings.HasPrefix(base, "LICENSE") || strings.HasSuffix(base, "_LICENSE")
	case ".md":
		return matchesAny(servableMarkdown, name)
	case ".json":
		return matchesAny(servableJSON, name)
	}
	_, ok := staticTypes[ext]
	return ok
}

func matchesAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}
