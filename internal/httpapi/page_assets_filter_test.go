package httpapi

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestAssetIndexKeepsEveryShippedFile(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", "..", "static"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files := root.FS()
	a, err := NewAssets(files)
	if err != nil {
		t.Fatal(err)
	}
	err = fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		if name == "images/theme-backgrounds/README.md" {
			return nil // authoring notes, left out by the staging script
		}
		if _, ok := a.Version(name); !ok {
			t.Errorf("static/%s is not indexed", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAssetIndexLeavesOutStrayFiles(t *testing.T) {
	kept := []string{
		"js/app.js", "css/site.css", "icons/services/plex.svg", "images/bg.webp",
		"vendor/roboto/Roboto-Variable.woff2", "vendor/xterm/LICENSE", "vendor/roboto/OFL.txt",
		"vendor/UI-FONTS.md", "vendor/terminal-fonts/licenses/Hack/LICENSE.md",
		"icons/services/LICENSE.md", "i18n/commands/de.json", "shell/tmux-sync.bash",
	}
	stray := []string{
		"CLAUDE.md", "AGENTS.md", "plans/p.md", "js/notes.md", "data/users.json",
		"js/data/users.json", "instance/config.json", "users.json", "js/config.json",
		".env", "js/.secret", ".claude/settings.json", "plans/todo.txt", "js/app.js.orig",
		"webssh.db", "server.key", "debug.log", "index.html", "js/README",
	}
	files := fstest.MapFS{}
	for _, name := range append(append([]string{}, kept...), stray...) {
		files[name] = &fstest.MapFile{Data: []byte("x")}
	}
	a, err := NewAssets(files)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range kept {
		if _, ok := a.Version(name); !ok {
			t.Errorf("%s is not indexed", name)
		}
	}
	for _, name := range stray {
		if _, ok := a.Version(name); ok {
			t.Errorf("%s is indexed", name)
		}
	}
}
