package servicemap

import (
	json "encoding/json/v2"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the expected maps of the recorded servers")

// render writes a map as text: one line per fact, so a wrong edge shows
// as one changed line.
func render(m *Map) string {
	var b strings.Builder
	name := map[string]string{"": "-"}
	for _, n := range m.Nodes {
		name[n.ID] = n.Name
		if n.Name == "" {
			name[n.ID] = n.ID
		}
	}
	fmt.Fprintf(&b, "host %s root=%v unstable=%v complete=%v\n", m.Hostname, m.Root, m.Unstable, m.Complete)
	for _, s := range m.Sources {
		fmt.Fprintf(&b, "source %s %s %s files=%d %v\n", s.Kind, name[s.Node], s.Status, s.Files, s.Notes)
	}
	for _, n := range m.Nodes {
		fmt.Fprintf(&b, "node %s %s %s state=%s proxy=%s networks=%v shares=%d", n.Kind, name[n.ID], n.Image, n.State, n.Proxy, n.Networks, len(n.Shares))
		for _, p := range n.Publish {
			fmt.Fprintf(&b, " %s:%d->%d/%s", p.Address, p.HostPort, p.Port, p.Protocol)
		}
		b.WriteByte('\n')
	}
	for _, r := range m.Routes {
		fmt.Fprintf(&b, "route %s%s %s tls=%v %q -> %s %s conditional=%v %s:%d %s\n", r.Domain, r.Path, r.Kind, r.TLS, r.Target, name[r.To], r.Reason, r.Conditional, r.Source.File, r.Source.Line, r.Source.Label)
	}
	for _, l := range m.Links {
		fmt.Fprintf(&b, "link %s %s -> %s %s\n", l.Kind, name[l.From], name[l.To], l.At)
	}
	for _, f := range m.Findings {
		fmt.Fprintf(&b, "finding %s %s %s %s port=%d\n", f.Severity, f.Code, name[f.Node], f.Route, f.Port)
	}
	return b.String()
}

// The recordings come from the servers of tests/lab/servicemap, whose
// every domain was requested; the expected maps name what answered.
func TestRecordedServers(t *testing.T) {
	files, err := filepath.Glob("testdata/servers/*.txt")
	if err != nil || len(files) < 5 {
		t.Fatalf("recordings %v %v", files, err)
	}
	for _, name := range files {
		t.Run(filepath.Base(name), func(t *testing.T) {
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			m, ok := Build(t.Context(), string(raw), time.Unix(1_800_000_000, 0))
			if !ok {
				t.Fatal("not a report")
			}
			got := render(m)
			golden := strings.TrimSuffix(name, ".txt") + ".golden"
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("map differs\n--- got\n%s--- want\n%s", got, want)
			}
			// The files hold a password hash and the compose files a
			// password; neither may reach the page.
			sent, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(sent), "leaves.the.server") || strings.Contains(string(raw), "never-leave-the-server") {
				t.Error("a secret left its place")
			}
		})
	}
}
