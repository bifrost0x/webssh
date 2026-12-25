package main

import (
	"crypto/ed25519"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/automation"
	"github.com/bifrost0x/webssh/internal/jobs"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/pyjson"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/vault"
)

// The schedule routes share the HTTPS rule of the automation routes: the
// documented loopback exception (DEBUG, homelab profile,
// AUTOMATION_ALLOW_INSECURE_LOOPBACK) lets a direct loopback request use
// plain HTTP, and without it both refuse with https_required.
func TestScheduleRoutesShareTheLoopbackException(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want int
	}{
		{"exception on", map[string]string{"DEBUG": "true", "AUTOMATION_ENABLED": "true", "AUTOMATION_ALLOW_INSECURE_LOOPBACK": "true"}, http.StatusOK},
		{"exception off", map[string]string{"DEBUG": "true", "AUTOMATION_ENABLED": "true"}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys, ts := openTestSystem(t, tc.env)
			if sys.automationHTTP == nil {
				t.Fatal("the automation routes are not wired")
			}
			c := signUp(t, ts.URL, "admin1", "first-password-1")
			for _, path := range []string{"/api/automation/state", "/api/automation/schedules"} {
				resp, body := get(t, c, ts.URL+path)
				if resp.StatusCode != tc.want || (tc.want == http.StatusForbidden && !strings.Contains(body, "https_required")) {
					t.Errorf("%s: %d %s", path, resp.StatusCode, body)
				}
			}
		})
	}
}

// With automation off, the schedule list over plain HTTP says so, as the
// state route does, instead of asking for HTTPS.
func TestScheduleListOverHTTPWhileAutomationIsOff(t *testing.T) {
	_, ts := openTestSystem(t, map[string]string{"AUTOMATION_ENABLED": "false"})
	c := signUp(t, ts.URL, "admin1", "first-password-1")
	for _, path := range []string{"/api/automation/state", "/api/automation/schedules"} {
		resp, body := get(t, c, ts.URL+path)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"code":"disabled"`) {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
}

// The recovery checklist lists the account's schedules (
// customer_workflows.py): id, name, enabled and the last status.
func TestRecoveryCheckListsSchedules(t *testing.T) {
	sys, ts := openTestSystem(t, nil)
	c := signUp(t, ts.URL, "admin1", "first-password-1")
	acc, err := sys.accounts.ByUsername(t.Context(), "admin1")
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.db.Write(t.Context(), func(tx *store.Tx) error {
		return automation.ImportScheduleTx(t.Context(), tx, automation.ImportedSchedule{ID: "00000000-0000-4000-8000-000000000001",
			UserID: acc.ID, Revision: 1, Enabled: false, Cron: "15 3 * * 1", Zone: "Europe/Berlin", NextAt: 1.8e9,
			LastStatus: automation.StatusPaused, Book: jsontext.Value(`{"id":"b1","name":"Nightly","steps":[],"stop_on_error":true}`),
			Targets: []jsontext.Value{}, KeyDigests: map[string]string{}, Binding: jsontext.Value("null"),
			Account: automation.AccountBinding{Incarnation: acc.Incarnation, AuthGeneration: acc.AuthGeneration}, Policy: "r"})
	}); err != nil {
		t.Fatal(err)
	}
	resp, body := get(t, c, ts.URL+"/api/account/recovery-check")
	want := `"schedules":[{"id":"00000000-0000-4000-8000-000000000001","name":"Nightly","enabled":false,"status":"paused"}]`
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, want) {
		t.Fatalf("recovery check: %d %s", resp.StatusCode, body)
	}
}

// The schedule tick of an idle server writes nothing to jobs_state.
func TestIdleScheduleTickWritesNoJobState(t *testing.T) {
	sys, _ := openTestSystem(t, nil)
	ran := func() bool {
		for _, i := range sys.jobs.List() {
			if i.Name == "automation.schedules" {
				return !i.LastRun.IsZero() && i.Runs == 0
			}
		}
		t.Fatal("the schedule tick is not registered")
		return false
	}
	deadline := time.Now().Add(3 * automation.ScheduleTickInterval)
	for !ran() {
		if time.Now().After(deadline) {
			t.Fatal("the schedule tick did not run")
		}
		time.Sleep(50 * time.Millisecond)
	}
	stored, err := (jobs.DBStore{DB: sys.db}).Load(t.Context())
	if err != nil || len(stored) != 0 {
		t.Fatalf("job state %+v, %v", stored, err)
	}
}

const testSchedule = "00000000-0000-4000-8000-000000000001"

// approvedSchedule stores an approved schedule of user 1 for one host that
// signs in with a saved password.
func approvedSchedule(t *testing.T, sys *system) (hostID, bookID string) {
	t.Helper()
	p := principal.Principal{UserID: 1, SessionID: "s1"}
	ctx := principal.With(t.Context(), p)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	profile, err := sys.hosts.SaveProfile(ctx, 1, protocol.HostsProfileSave{Name: jsontext.Value(`"Nightly"`), Host: jsontext.Value(`"box.example"`),
		Port: jsontext.Value(`22`), Username: jsontext.Value(`"root"`), AuthType: jsontext.Value(`"password"`)})
	must(err)
	id, _ := pyjson.Get(profile, "id")
	target := map[string]any{"method": vault.MethodCreate, "resource_id": id, "name": "Nightly", "password": "box-secret", "confirm_target": true}
	body, _ := json.Marshal(map[string]any{"operation": "native", "mutation": target})
	prepared, err := sys.vault.Prepare(ctx, body)
	must(err)
	delete(target, "method")
	target["intent"], _ = pyjson.Get(prepared, "intent")
	body, _ = json.Marshal(target)
	_, err = sys.vault.Apply(ctx, vault.MethodCreate, "", body, "")
	must(err)
	public, _, err := ed25519.GenerateKey(nil)
	must(err)
	key, err := ssh.NewPublicKey(public)
	must(err)
	must(sys.hostkeys.Record(ctx, 1, "box.example", 22, key))
	book, err := sys.automation.SaveRunbook(ctx, 1, jsontext.Value(`{"name":"Updates für Linux","steps":[{"name":"one","command":"id"}]}`))
	must(err)
	snap, err := sys.automation.Workflows().Review(ctx, p, jsontext.Value(`{"runbook_id":"`+book.ID+`","profile_ids":[`+string(id)+`]}`))
	must(err)
	binding, err := sys.vault.ScheduleBinding(ctx, 1, snap.Targets)
	must(err)
	account, err := scheduleAccounts{sys.accounts, sys.sessions}.ScheduleAccount(ctx, 1)
	must(err)
	_, policy, err := schedulePolicy{sys.settings}.AutomationPolicy(ctx)
	must(err)
	must(sys.db.Write(ctx, func(tx *store.Tx) error {
		return automation.ImportScheduleTx(ctx, tx, automation.ImportedSchedule{ID: testSchedule, UserID: 1, Revision: 1, Enabled: true,
			Cron: "0 7 * * 1-5", Zone: "Europe/Berlin", NextAt: 2.8e9, LastStatus: automation.StatusWaiting, Book: snap.Book,
			Targets: snap.Targets, KeyDigests: snap.KeyDigests, Binding: binding, Account: account, Policy: policy})
	}))
	if status, reason := scheduleStatus(t, sys); status != `"waiting"` {
		t.Fatalf("approved schedule: %s, %s", status, reason)
	}
	must(json.Unmarshal(id, &hostID))
	return hostID, book.ID
}

func scheduleStatus(t *testing.T, sys *system) (status, reason string) {
	t.Helper()
	list, err := sys.schedules.List(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := pyjson.Get(list[0], "last_status")
	r, _ := pyjson.Get(list[0], "review_reason")
	return string(s), string(r)
}

// A workflow changed after the approval ends its schedule: the list says
// so, and a manual run from the schedule reviews the workflow as it is now.
func TestScheduleAfterAWorkflowChange(t *testing.T) {
	sys, ts := openTestSystem(t, map[string]string{"AUTOMATION_ENABLED": "true"})
	signUp(t, ts.URL, "admin1", "first-password-1")
	enableCredentials(t, sys)
	_, book := approvedSchedule(t, sys)
	p := principal.Principal{UserID: 1, SessionID: "s1"}
	ctx := principal.With(t.Context(), p)
	if _, err := sys.automation.SaveRunbook(ctx, 1, jsontext.Value(`{"id":"`+book+`","name":"Updates für Linux","steps":[{"name":"one","command":"uptime"}]}`)); err != nil {
		t.Fatal(err)
	}
	if status, reason := scheduleStatus(t, sys); status != `"needs_review"` || reason != `"workflow_changed"` {
		t.Fatalf("changed workflow: %s, %s", status, reason)
	}
	run, err := sys.schedules.PrepareRun(ctx, p, testSchedule)
	if err != nil || !strings.Contains(string(run), "uptime") {
		t.Fatalf("manual run of the schedule: %s, %v", run, err)
	}
}

// A host that moves from password to key sign-in needs a new approval of
// its schedules, and the new review accepts the key.
func TestScheduleAfterASwitchToAKey(t *testing.T) {
	r := newKeySetupRig(t)
	hostID, book := approvedSchedule(t, r.sys)
	ctx := principal.With(t.Context(), r.user)
	hosts := keysetupHosts{r.sys}
	host, err := hosts.Host(ctx, 1, hostID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := keysetupKeys{r.sys.vault}.Create(ctx, "Box", false, r.grant(t))
	if err != nil {
		t.Fatal(err)
	}
	if unused, err := hosts.UseKey(ctx, 1, hostID, host, key.ID); err != nil || unused == "" {
		t.Fatalf("switch: unused password %q, %v", unused, err)
	}
	if status, reason := scheduleStatus(t, r.sys); status != `"needs_review"` || reason != `"host_changed"` {
		t.Fatalf("switched host: %s, %s", status, reason)
	}
	snap, err := r.sys.automation.Workflows().Review(ctx, r.user, jsontext.Value(`{"runbook_id":"`+book+`","profile_ids":["`+hostID+`"]}`))
	if err != nil || len(snap.KeyDigests) != 1 {
		t.Fatalf("new review: %d keys, %v", len(snap.KeyDigests), err)
	}
}
