//go:build lab

// The lab test of the migration: a data directory that the Python release
// 3.3.1 wrote with connections to the shared test lab
// (tests/golden/fixture/lab/datadir-connections.tar), migrated by Go at
// the first start, and then the connections over the migrated records with
// the server's own wiring:
//
//	WEBSSH_LAB_JSON=…/tests/lab/runtime/lab.json \
//	  go test -tags lab -run TestLabMigrated ./cmd/webssh
//
// It fails, not skips, when the lab is missing.
package main

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/automation"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
)

const labFixture = "../../tests/golden/fixture/lab/datadir-connections"

type labVariant struct {
	UserID     int64             `json:"user_id"`
	Profiles   map[string]string `json:"profiles"`
	ScheduleID string            `json:"schedule_id"`
	SSHUsers   struct {
		Key      string `json:"key"`
		Password string `json:"password"`
	} `json:"ssh_users"`
}

// refuseHostKey answers no to every prompt: the migrated known_hosts must
// already trust every host on the route.
type refuseHostKey struct{}

func (refuseHostKey) HostKey(context.Context, client.HostKeyPrompt) (bool, error) { return false, nil }
func (refuseHostKey) Banner(context.Context, client.BannerPrompt) (bool, error)   { return true, nil }

// labInventory is the part of tests/lab/runtime/lab.json the test reads.
type labInventory struct {
	RuntimeDir string `json:"runtime_dir"`
	Services   map[string]struct {
		Host         *string `json:"host"`
		Port         *int    `json:"port"`
		InternalHost string  `json:"internal_host"`
	} `json:"services"`
}

// recordedEndpoints are the published lab endpoints that 3.3.1 stored in
// the fixture: the saved hosts, the jump host, the SOCKS5 proxy and the
// host patterns of known_hosts. The archive stays as 3.3.1 wrote it, so the
// lab must publish these services at the default bindings of
// tests/lab/lab.env.
var recordedEndpoints = map[string]string{
	"ssh-modern":  "127.0.0.1:12201",
	"ssh-bastion": "127.0.0.1:12202",
	"socks-open":  "127.0.0.1:11080",
}

// requireRecordedEndpoints fails the test with the reason when the running
// lab publishes a service of the fixture elsewhere.
func requireRecordedEndpoints(t *testing.T, lab labInventory) {
	t.Helper()
	for name, want := range recordedEndpoints {
		svc := lab.Services[name]
		got := "unpublished"
		if svc.Host != nil && svc.Port != nil {
			got = fmt.Sprintf("%s:%d", *svc.Host, *svc.Port)
		}
		if got != want {
			t.Fatalf("lab service %s is at %s, the fixture was written against %s: restore LAB_BIND and the LAB_PORT_* defaults in tests/lab/lab.env", name, got, want)
		}
	}
}

// hostKeyKinds names the host key file of the lab for a key type.
var hostKeyKinds = map[string]string{"ssh-ed25519": "ed25519", "ecdsa-sha2-nistp256": "ecdsa", "ssh-rsa": "rsa"}

// trustRunningLab replaces the host keys in the copy's known_hosts with
// those of the running lab: the lab makes new host keys on every start,
// the fixture holds the keys of the run it was written in. Every line
// keeps its host pattern and key type, as the Python release would have
// written it for the running lab; a line of another host fails the test.
func trustRunningLab(t *testing.T, dataDir string, userID int64, labJSON string) {
	t.Helper()
	raw, err := os.ReadFile(labJSON) // #nosec G304 -- the lab inventory
	if err != nil {
		t.Fatal(err)
	}
	var lab labInventory
	if err := json.Unmarshal(raw, &lab, json.RejectUnknownMembers(false)); err != nil {
		t.Fatal(err)
	}
	requireRecordedEndpoints(t, lab)
	patterns := map[string]string{}
	for _, name := range []string{"ssh-modern", "ssh-bastion", "ssh-inner"} {
		svc := lab.Services[name]
		if svc.Host != nil && svc.Port != nil {
			patterns[fmt.Sprintf("[%s]:%d", *svc.Host, *svc.Port)] = name
		}
		patterns[svc.InternalHost] = name
	}
	path := filepath.Join(dataDir, "users", fmt.Sprintf("user_%d", userID), "known_hosts")
	old, err := os.ReadFile(path) // #nosec G304 -- the extracted fixture
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for line := range strings.Lines(string(old)) {
		fields := strings.Fields(line)
		if len(fields) != 3 || patterns[fields[0]] == "" || hostKeyKinds[fields[1]] == "" {
			t.Fatalf("known_hosts of the fixture: unexpected line %q", line)
		}
		pub := filepath.Join(lab.RuntimeDir, "ssh", "hostkeys", patterns[fields[0]], "ssh_host_"+hostKeyKinds[fields[1]]+"_key.pub")
		key, err := os.ReadFile(pub) // #nosec G304 -- a public host key of the lab
		if err != nil {
			t.Fatal(err)
		}
		current := strings.Fields(string(key))
		if len(current) < 2 || current[0] != fields[1] {
			t.Fatalf("%s: %q", pub, key)
		}
		fmt.Fprintf(&out, "%s %s %s\n", fields[0], fields[1], current[1])
	}
	if err := os.WriteFile(path, []byte(out.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// labFixtureDataDir extracts the fixture with the host keys of the
// running lab (WEBSSH_LAB_JSON, by default tests/lab/runtime/lab.json).
func labFixtureDataDir(t *testing.T) (string, labVariant) {
	t.Helper()
	labJSON := os.Getenv("WEBSSH_LAB_JSON")
	if labJSON == "" {
		labJSON = filepath.Join("..", "..", "tests", "lab", "runtime", "lab.json")
	}
	if _, err := os.Stat(labJSON); err != nil {
		t.Fatalf("lab not available (set WEBSSH_LAB_JSON): %v", err)
	}
	raw, err := os.ReadFile(labFixture + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var facts labVariant
	if err := json.Unmarshal(raw, &facts, json.RejectUnknownMembers(false)); err != nil {
		t.Fatal(err)
	}
	dir := extractGolden(t, "../lab/datadir-connections.tar")
	trustRunningLab(t, dir, facts.UserID, labJSON)
	return dir, facts
}

func TestLabMigratedConnections(t *testing.T) {
	dir, facts := labFixtureDataDir(t)
	env := map[string]string{
		"DATA_DIR": dir, "SESSION_COOKIE_SECURE": "false", "TMPDIR": t.TempDir(), "BACKUP_TEMP_DIR": t.TempDir(),
		"BLOCK_INTERNAL_SSH": "false", "PROXY_JUMP_REMOTE_DNS_ALLOWLIST": "ssh-inner.lab.test",
		"SOCKS_REMOTE_DNS_ALLOWLIST": "ssh-inner.lab.test",
	}
	sys, err := openSystem(t.Context(), bootInput{lookup: lookupMap(env), log: slog.New(slog.DiscardHandler),
		stopping: func() bool { return false }, fastHashing: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sys.close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	if !sys.startup.Migrated {
		t.Fatalf("the first start did not migrate: %+v", sys.startup)
	}
	ctx := t.Context()

	// SOCKS5 (E21) with a migrated key (E23) and the migrated known_hosts
	// (E24): the saved host is resolved as the terminal resolves it.
	target, err := sys.hosts.Resolve(ctx, facts.UserID, facts.Profiles["socks"])
	if err != nil {
		t.Fatal(err)
	}
	target.Owner = facts.UserID
	conn, err := sys.shells.Dial(ctx, target, refuseHostKey{})
	if err != nil {
		t.Fatalf("SOCKS5 profile: %v", err)
	}
	var stdout bytes.Buffer
	if code, err := conn.Exec(ctx, "id -un", nil, &stdout, &bytes.Buffer{}); err != nil || code != 0 || stdout.String() != facts.SSHUsers.Key+"\n" {
		t.Errorf("SOCKS5 profile: exit %d, %q, %v", code, stdout.String(), err)
	}
	_ = conn.Close()

	// The approved schedule (E15) keeps its approval and runs at once over
	// the saved password (E32) and the jump host (E20) without a new
	// review.
	var approved int
	if err := sys.db.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE automation_schedules SET next_at = ? WHERE id = ? AND enabled = 1`,
			time.Now().Unix(), facts.ScheduleID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		approved = int(n)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if approved != 1 {
		t.Fatalf("the migrated schedule is not active")
	}
	if err := sys.schedules.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	run := scheduledRun(t, sys.automation, facts.UserID, facts.ScheduleID)
	if run.Status != automation.StatusSucceeded || len(run.Targets) != 2 {
		t.Fatalf("scheduled run: %+v", run)
	}
	want := map[string]string{facts.Profiles["direct"]: facts.SSHUsers.Password + "\n", facts.Profiles["jump"]: facts.SSHUsers.Key + "\n"}
	for _, tg := range run.Targets {
		if len(tg.Steps) != 1 || tg.Steps[0].Status != automation.StatusSucceeded || tg.Steps[0].Stdout != want[tg.ID] {
			t.Errorf("target %s (%s): %+v", tg.Name, tg.ID, tg.Steps)
		}
	}
}

// scheduledRun waits for the run the schedule started to finish.
func scheduledRun(t *testing.T, svc *automation.Service, owner int64, scheduleID string) automation.Run {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		runs, err := svc.History(t.Context(), owner)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range runs {
			if r.ScheduleID != nil && *r.ScheduleID == scheduleID && r.Finished {
				return r
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the scheduled run did not finish")
	return automation.Run{}
}
