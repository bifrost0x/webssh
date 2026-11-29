//go:build lab

package automation

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/netpolicy"
	"github.com/bifrost0x/webssh/internal/platform"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/hostkey"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/store/storetest"
)

// legacyResolver marks the hops of the lab's legacy server for the SHA-1
// era algorithms, as the saved host's opt-in does.
type legacyResolver struct {
	*world
	legacy bool
}

func (r legacyResolver) Resolve(ctx context.Context, userID int64, id string) (client.Target, error) {
	t, err := r.world.Resolve(ctx, userID, id)
	t.Hop.Legacy = r.legacy
	return t, err
}

// droppingDialer can close every open connection, as a network outage
// does.
type droppingDialer struct {
	d     *client.Dialer
	mu    sync.Mutex
	conns []Conn
}

func (l *droppingDialer) Dial(ctx context.Context, t client.Target, ix client.Interaction) (Conn, error) {
	c, err := l.d.Dial(ctx, t, ix)
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *droppingDialer) drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
	l.conns = nil
}

// TestLabDetachedSteps runs detached steps against ssh-modern (Alpine,
// BusyBox) and ssh-legacy (Debian, dash), neither with systemd: the
// setsid runner. It checks the lost connection, the restart with the
// collection, the cancel, the time limit, sudo and that the lab is not
// taken for the host of this process.
func TestLabDetachedSteps(t *testing.T) {
	path := os.Getenv("WEBSSH_LAB_JSON")
	if path == "" {
		path = filepath.Join("..", "..", "tests", "lab", "runtime", "lab.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("lab not available (set WEBSSH_LAB_JSON): %v", err)
	}
	var l labFile
	if err := json.Unmarshal(raw, &l); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ service, user, secret string }{
		{"ssh-modern", "pwuser", "secrets/ssh-pwuser"},
		{"ssh-legacy", "legacyuser", "secrets/ssh-legacyuser"},
	} {
		t.Run(c.service, func(t *testing.T) {
			pw, err := os.ReadFile(filepath.Join(l.RuntimeDir, c.secret))
			if err != nil {
				t.Fatal(err)
			}
			labDetached(t, l.Services[c.service].Host, l.Services[c.service].Port, c.user, strings.TrimSpace(string(pw)), c.service == "ssh-legacy")
		})
	}
}

func labDetached(t *testing.T, host string, port int, user, pw string, legacy bool) {
	log := slog.New(slog.DiscardHandler)
	policy, err := netpolicy.New(netpolicy.Config{Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	db := storetest.Open(t, hostkey.Schema(), Schema())
	keys := hostkey.New(db, log)
	dialer := &droppingDialer{d: &client.Dialer{Net: policy, HostKeys: keys}}
	w := newWorld()
	w.profiles = []string{`{"id":"lab","name":"Lab","host":"` + host + `","port":` + strconv.Itoa(port) +
		`,"username":"` + user + `","auth_type":"password","group":"Lab"}`}
	w.jumps, w.passwords, w.bindings = nil, map[string]string{"lab": pw}, map[string]string{"lab": "g1"}
	conn, err := dialer.d.Dial(t.Context(), client.Target{Owner: owner, Hop: client.Hop{Host: host, Port: port, User: user, Legacy: legacy,
		Auth: client.Auth{Password: pw}}}, acceptOnce{})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	ps := platform.ReadSelf()
	self := remotecmd.SelfMatch{BootID: ps.BootID, ContainerID: ps.ContainerID, PID: ps.PID, StartTicks: ps.StartTicks}
	newSvc := func() *Service {
		s, err := New(Options{DB: db, Records: w, Passwords: w, Keys: w, HostTrust: labTrust{keys}, Resolver: legacyResolver{w, legacy},
			Dialer: dialer, Switches: w, Quotas: w, StepUp: &principaltest.StepUp{}, Logger: log, Detach: true, MaxParallelHosts: 4, Self: self})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
		return s
	}
	s := newSvc()
	ctx := t.Context()
	start := func(s *Service, body string) Run {
		t.Helper()
		b, err := s.SaveRunbook(ctx, owner, jsontext.Value(body))
		if err != nil {
			t.Fatal(err)
		}
		f, err := s.Freeze(ctx, owner, b.ID, []string{"lab"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.dispatch(ctx, job{userID: owner, sessionID: "s", frozen: f})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	running := func(s *Service, id string) {
		t.Helper()
		waitFor(t, "the started job", func() bool {
			r, err := s.Run(ctx, owner, id)
			return err == nil && r.Targets[0].Steps[0].Execution != "" && r.Targets[0].Steps[0].Status == StatusRunning
		})
		time.Sleep(time.Second)
	}

	// A plain step: the login shell runs it detached, with its output.
	r := finished(t, s, start(s, `{"name":"Plain","steps":[{"name":"who","command":"id -un; echo err >&2; exit 3"}]}`).ID, 60*time.Second)
	if st := r.Targets[0].Steps[0]; st.Status != StatusFailed || *st.ExitCode != 3 || st.Stdout != user+"\n" || st.Stderr != "err\n" ||
		st.Execution != remotecmd.JobSetsid {
		t.Fatalf("plain step: %+v", st)
	}

	// The connection drops in the middle of the step: it finishes and is
	// collected.
	id := start(s, `{"name":"Drop","steps":[{"name":"wait","command":"echo begin; sleep 4; echo end"}]}`).ID
	running(s, id)
	dialer.drop()
	r = finished(t, s, id, 90*time.Second)
	if st := r.Targets[0].Steps[0]; r.Status != StatusSucceeded || st.Stdout != "begin\nend\n" {
		t.Fatalf("after a lost connection: %+v", r)
	}

	// WebSSH stops in the middle of the step; the next start collects it.
	id = start(s, `{"name":"Restart","steps":[{"name":"wait","command":"sleep 4; echo after"},{"name":"next","command":"true"}]}`).ID
	running(s, id)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = newSvc()
	deadline := time.Now().Add(60 * time.Second)
	for s.Reconcile(ctx) > 0 && time.Now().Before(deadline) {
	}
	r, err = s.Run(ctx, owner, id)
	if st := r.Targets[0].Steps; err != nil || st[0].Status != StatusSucceeded || st[0].Stdout != "after\n" || !st[0].Recovered || st[1].Status != StatusSkipped {
		t.Fatalf("collected after the restart: %+v %v", r, err)
	}

	// A cancel ends the work on the host.
	id = start(s, `{"name":"Cancel","steps":[{"name":"long","command":"sleep 31"}]}`).ID
	running(s, id)
	if err := s.Cancel(ctx, owner, id, true); err != nil {
		t.Fatal(err)
	}
	if r = finished(t, s, id, 60*time.Second); r.Targets[0].Steps[0].Status != StatusCancelled {
		t.Fatalf("cancelled: %+v", r.Targets[0].Steps[0])
	}
	check := finished(t, s, start(s, `{"name":"Gone","steps":[{"name":"ps","command":"ps -eo args 2>/dev/null || ps -o args; true"}]}`).ID, 60*time.Second)
	if out := check.Targets[0].Steps[0].Stdout; strings.Contains(out, "sleep 31") {
		t.Fatalf("the cancelled step still runs:\n%s", out)
	}

	// The time limit of the step ends it on the host.
	r = finished(t, s, start(s, `{"name":"Slow","steps":[{"name":"slow","command":"echo begin; sleep 30","timeout":1}]}`).ID, 60*time.Second)
	if st := r.Targets[0].Steps[0]; st.Status != StatusFailed || st.Reason == nil || *st.Reason != "timeout" || st.Stdout != "begin\n" {
		t.Fatalf("time limit: %+v", st)
	}

	// sudo without a password: the step fails as before.
	r = finished(t, s, start(s, `{"name":"Sudo","steps":[{"name":"sudo","command":"true","sudo":true}]}`).ID, 60*time.Second)
	if st := r.Targets[0].Steps[0]; st.Status != StatusFailed || st.ExitCode == nil || *st.ExitCode == 0 {
		t.Fatalf("sudo: %+v", st)
	}

	// The lab container shares this kernel but does not run this process.
	if found, err := s.selfHosts(ctx, owner); err != nil || len(found) != 0 {
		t.Fatalf("lab taken for the host of WebSSH: %v %v", found, err)
	}
	// Nothing is left in the job directory.
	left := finished(t, s, start(s, `{"name":"Left","steps":[{"name":"ls","command":"ls -A ~/.local/state/webssh-jobs | grep -c . || true"}]}`).ID, 60*time.Second)
	if out := strings.TrimSpace(left.Targets[0].Steps[0].Stdout); out != "0" && out != "1" {
		t.Fatalf("jobs left on the host: %q", out)
	}
	_ = db.Read(ctx, func(tx *store.Tx) error { return nil })
}
