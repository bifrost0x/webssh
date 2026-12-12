package main

import (
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

var updateRealtimeAccess = flag.Bool("update-realtime-access", false, "rewrite testdata/realtime-access.txt from the mounted realtime routes")

// Every realtime request of the catalog is pinned with the rules the
// dispatcher applies before its handler runs: whether the browser session
// is checked again first (mutates), its rate bucket and its payload bound.
// A message is only reachable by a signed-in account; the handlers scope
// every object to that account. Turning off the session check, dropping a
// rate bucket or raising a bound fails here and has to be made in the
// table on purpose, as the HTTP routes are pinned in
// internal/httpapi/testdata/route-access.txt. A message no area mounts in
// this configuration (gateway variants need their own setup) is listed as
// not mounted, so a new message is never left out.
func TestRealtimeAccessTable(t *testing.T) {
	env := backupEnv(t)
	env["SMB_ENABLED"], env["SMB_ALLOWED_TARGETS"] = "true", "192.0.2.10"
	sys, err := openSystem(t.Context(), bootInput{lookup: lookupMap(maps.Clone(env)), log: slog.New(slog.DiscardHandler),
		stopping: func() bool { return false }, fastHashing: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sys.close() })
	specs := sys.realtime.Specs()
	var lines []string
	for _, m := range protocol.V1() {
		if m.Dir != protocol.ClientRequest {
			continue
		}
		spec, ok := specs[m.Name]
		if !ok {
			lines = append(lines, m.Name+"\t"+m.Owner+"\tnot mounted")
			continue
		}
		rate := spec.RateKey
		if rate == "" {
			rate = "-"
		}
		lines = append(lines, fmt.Sprintf("%s\t%s\tmutates=%t\trate=%s\tmax_payload=%d", m.Name, m.Owner, spec.Mutates, rate, spec.MaxPayload))
		delete(specs, m.Name)
	}
	for name := range specs {
		t.Errorf("%s is mounted but not in the protocol catalog", name)
	}
	slices.Sort(lines)
	got := strings.Join(lines, "\n") + "\n"
	path := filepath.Join("testdata", "realtime-access.txt")
	if *updateRealtimeAccess {
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	wantSet := map[string]bool{}
	for l := range strings.SplitSeq(strings.TrimSpace(string(want)), "\n") {
		wantSet[l] = true
	}
	for _, l := range lines {
		if !wantSet[l] {
			t.Errorf("not in the table: %s", l)
		}
		delete(wantSet, l)
	}
	for l := range wantSet {
		t.Errorf("in the table but not mounted so: %s", l)
	}
}
