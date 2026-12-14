package commands

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

type guided struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Command    string   `json:"command"`
	Parameters string   `json:"parameters"`
	OS         []string `json:"os"`
	Category   string   `json:"category"`
	Topic      string   `json:"topic"`
	Needs      string   `json:"needs"`
	Sudo       bool     `json:"sudo"`
	Steps      []string `json:"steps"`
	Safety     struct {
		Impact     string `json:"impact"`
		Tool       string `json:"tool"`
		Command    string `json:"command"`
		Parameters string `json:"parameters"`
	} `json:"safety"`
}

func (g guided) text() string {
	if g.Parameters == "" {
		return g.Command
	}
	return g.Command + " " + g.Parameters
}

// Every built-in template has a guide entry the session panel can use, and
// a combination is exactly its steps joined by "&&".
func TestGuideCoversEveryTemplate(t *testing.T) {
	t.Parallel()
	items, err := SystemCommands()
	if err != nil {
		t.Fatal(err)
	}
	topics := strings.Fields("updates packages services logs disk processes system users network files docker git database")
	needs := strings.Fields("apt dnf pacman zypper apk pkg brew winget systemd openrc")
	systems := strings.Fields("all linux macos bsd windows")
	categories := strings.Fields("system files network docker git database")
	impacts := strings.Fields("read-only network-load changes-system deletes-data")
	byID := map[string]guided{}
	var all []guided
	for _, it := range items {
		if !validStoredCommand(it) {
			t.Fatalf("template %s is not a valid command", it)
		}
		var g guided
		if err := json.Unmarshal(it, &g); err != nil {
			t.Fatalf("%s: %v", it, err)
		}
		if _, dup := byID[g.ID]; dup || g.ID == "" {
			t.Fatalf("id %q is empty or used twice", g.ID)
		}
		byID[g.ID] = g
		all = append(all, g)
	}
	for _, g := range all {
		switch {
		case !slices.Contains(topics, g.Topic):
			t.Errorf("%s: topic %q", g.ID, g.Topic)
		case g.Needs != "" && !slices.Contains(needs, g.Needs):
			t.Errorf("%s: needs %q", g.ID, g.Needs)
		case !slices.Contains(categories, g.Category):
			t.Errorf("%s: category %q", g.ID, g.Category)
		case !slices.Contains(impacts, g.Safety.Impact) || g.Safety.Tool == "":
			t.Errorf("%s: safety %+v", g.ID, g.Safety)
		case g.Safety.Command != g.Command || g.Safety.Parameters != g.Parameters:
			t.Errorf("%s: safety describes %q %q, not the template", g.ID, g.Safety.Command, g.Safety.Parameters)
		case len(g.OS) == 0 || slices.ContainsFunc(g.OS, func(os string) bool { return !slices.Contains(systems, os) }):
			t.Errorf("%s: os %q", g.ID, g.OS)
		case strings.ContainsAny(g.text(), "\r\n"):
			t.Errorf("%s: a template is one line", g.ID)
		}
		if len(g.Steps) == 0 {
			continue
		}
		var parts []string
		worst := 0
		for _, id := range g.Steps {
			step, ok := byID[id]
			if !ok || len(step.Steps) > 0 {
				t.Fatalf("%s: step %q is not a single template", g.ID, id)
			}
			parts = append(parts, step.text())
			worst = max(worst, slices.Index(impacts, step.Safety.Impact))
		}
		if len(parts) < 2 || g.text() != strings.Join(parts, " && ") {
			t.Errorf("%s: %q is not its steps %q", g.ID, g.text(), parts)
		}
		if g.Safety.Impact != impacts[worst] {
			t.Errorf("%s: impact %q, its steps reach %q", g.ID, g.Safety.Impact, impacts[worst])
		}
		if g.Sudo {
			t.Errorf("%s: a combination takes sudo from its steps", g.ID)
		}
	}
}
