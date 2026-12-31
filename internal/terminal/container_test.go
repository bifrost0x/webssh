package terminal

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

func containerOpen(name string) protocol.TerminalOpen {
	return protocol.TerminalOpen{Ch: 1, RequestID: "r1", Rows: 24, Cols: 80,
		Target: protocol.OpenTarget{ProfileID: "pve", AuthType: protocol.AuthKey, Container: name}}
}

var testContainerID = strings.Repeat("0a", 32)

func TestContainerRunsDockerExecAsTheProgram(t *testing.T) {
	r := guestRig(t)
	audit := &recordingAudit{}
	r.m.audit = audit
	peer := user(t, 1)
	res := openTmux(t, r, peer, containerOpen("web-1"))
	h := r.host(t, 0)
	if len(h.started) != 1 || h.started[0] != containerLine(testContainerID) || !slices.Equal(h.ran(), []string{containerProbe + "'web-1'"}) {
		t.Fatalf("started %q, ran %q", h.started, h.ran())
	}
	if i := res.Info; i.Container != "web-1" || i.GuestName != "web-1" || i.Guest != protocol.ContainerGuest || i.Herdr || i.UseHerdr || i.UseTmux {
		t.Fatalf("info %+v", i)
	}
	if _, err := r.m.SessionConn(1, res.SessionID); fault.CodeOf(err) != fault.NotFound {
		t.Fatalf("connection of a container session: %v", err)
	}
	if werr := call(t, r.m, peer, protocol.TypeTerminalClose, protocol.SessionRef{SessionID: res.SessionID}, nil); werr != nil {
		t.Fatal(werr)
	}
	eventually(t, "closed audited", func() bool { ev, _ := audit.only("SSH_SESSION_CLOSED"); return len(ev) == 1 })
	events, kv := audit.only("SSH_SESSION_OPENED", "SSH_SESSION_CLOSED")
	for i := range events {
		if !strings.Contains(fmt.Sprintln(kv[i]...), "container web-1") {
			t.Errorf("%s lacks the container: %v", events[i], kv[i])
		}
	}
}

// Every refusal ends the attempt; none falls back to a shell of the host.
func TestContainerNeverBecomesAHostShell(t *testing.T) {
	for status, reason := range map[int]string{41: "container_engine", 42: "container_denied", 43: "container_missing",
		44: "container_stopped", 45: "container_no_shell", 1: "container_failed", 127: "container_failed"} {
		r := guestRig(t)
		r.next = func() *fakeHost { return &fakeHost{container: status} }
		audit := &recordingAudit{}
		r.m.audit = audit
		werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, containerOpen("web-1"), nil)
		if werr == nil || werr.Code != fault.NotAvailable || werr.Details["reason"] != reason {
			t.Errorf("status %d: %+v", status, werr)
		}
		h := r.host(t, 0)
		if len(h.started) != 0 || h.closed != 1 {
			t.Errorf("status %d: started %q, closed %d", status, h.started, h.closed)
		}
		if _, kv := audit.only("SSH_CONNECT_FAILED"); len(kv) != 1 || !strings.Contains(fmt.Sprintln(kv[0]...), "container web-1") {
			t.Errorf("status %d: audit %v", status, kv)
		}
	}
}

// Without the ID of exactly this container nothing starts.
func TestContainerNeedsItsID(t *testing.T) {
	for _, report := range []string{"locale: warning\n", "webssh:db\n", "webssh:" + testContainerID + "; id\n"} {
		r := guestRig(t)
		r.next = func() *fakeHost { return &fakeHost{report: report} }
		werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, containerOpen("web-1"), nil)
		if werr == nil || werr.Details["reason"] != "container_failed" || len(r.host(t, 0).started) != 0 {
			t.Errorf("%q: %+v", report, werr)
		}
	}
}

// Docker reads the beginning of an ID as a name. The probe runs here with a
// docker command that answers for the container it was given.
func TestContainerProbeWantsTheExactName(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	socket, err := net.Listen("unix", filepath.Join(dir, "docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	fake := "#!/bin/sh\ncase \"$3\" in inspect) echo \"running $ID $NAME\";; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o700); err != nil { //nolint:gosec // a program
		t.Fatal(err)
	}
	probe := strings.Replace(containerProbe, "s=/var/run/docker.sock", "s="+filepath.Join(dir, "docker.sock"), 1)
	for name, status := range map[string]int{"/db": 0, "db": 0, "/other": 43, "/dbx": 43} {
		cmd := exec.Command(sh, "-c", probe+"'db'")
		cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "ID=" + testContainerID, "NAME=" + name}
		out, _ := cmd.CombinedOutput()
		if got := cmd.ProcessState.ExitCode(); got != status || containerID.Match(out) != (status == 0) {
			t.Errorf("%s: exit %d, %q", name, got, out)
		}
	}
}

func TestContainerRefusals(t *testing.T) {
	with := func(change func(*protocol.OpenTarget)) protocol.TerminalOpen {
		req := containerOpen("web-1")
		change(&req.Target)
		return req
	}
	requests := map[string]protocol.TerminalOpen{
		"both kinds": with(func(o *protocol.OpenTarget) { o.Guest = 101 }),
		"tmux":       with(func(o *protocol.OpenTarget) { o.UseTmux = true }),
		"herdr":      with(func(o *protocol.OpenTarget) { o.UseHerdr = true }),
		"startup":    with(func(o *protocol.OpenTarget) { o.Startup = &protocol.Startup{Commands: "reboot"} }),
	}
	for _, name := range []string{"-it", "a b", "a'b", "a;b", "a\nb", "$(id)", "a/b", strings.Repeat("a", 129)} {
		requests[name] = containerOpen(name)
	}
	for name, req := range requests {
		r := guestRig(t)
		if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, req, nil); werr == nil || werr.Code != fault.InvalidValue {
			t.Errorf("%q: %+v", name, werr)
		}
		if len(r.hosts) != 0 {
			t.Errorf("%q: dialled", name)
		}
	}
}

// The saved host may have been given another address in another browser.
func TestContainerStaysOnTheServerThePageNames(t *testing.T) {
	saved, err := stubProfiles{}.Resolve(t.Context(), 1, "pve")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		host string
		port int
		ok   bool
	}{
		"same":          {strings.ToUpper(saved.Hop.Host) + ".", saved.Hop.Port, true},
		"another host":  {"elsewhere.lan", saved.Hop.Port, false},
		"another port":  {saved.Hop.Host, saved.Hop.Port + 1, false},
		"no host named": {"", 0, true},
	} {
		r := guestRig(t)
		req := containerOpen("web-1")
		req.Target.Host, req.Target.Port = c.host, c.port
		werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, req, nil)
		if c.ok && werr != nil || !c.ok && (werr == nil || werr.Details["reason"] != "container_moved" || len(r.hosts) != 0) {
			t.Errorf("%s: %+v, %d connections", name, werr, len(r.hosts))
		}
	}
}

// A page from before the containers sends back the number it was told.
func TestContainerGuestOpensNothing(t *testing.T) {
	for _, profile := range []string{"", "pve"} {
		r := guestRig(t)
		req := containerOpen("")
		req.Target.ProfileID, req.Target.Guest = profile, protocol.ContainerGuest
		if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, req, nil); werr == nil || len(r.hosts) != 0 {
			t.Errorf("profile %q: %+v, %d connections", profile, werr, len(r.hosts))
		}
	}
}

type openShare struct{ SharedHosts }

func (openShare) Open(context.Context, principal.Principal, string) (client.Target, string, error) {
	return client.Target{Hop: client.Hop{Host: "h.lan", Port: 22, User: "u", Auth: client.Auth{KeyID: "k"}}}, "owner", nil
}

// A shared host gives the login shell and nothing else.
func TestContainerOfASharedHostIsRefused(t *testing.T) {
	r := guestRig(t)
	r.m.shared = openShare{}
	req := containerOpen("web-1")
	req.Target.ProfileID = sharePrefix + "s1"
	if werr := call(t, r.m, user(t, 1), protocol.TypeTerminalOpen, req, nil); werr == nil || werr.Code != fault.NotAvailable {
		t.Errorf("%+v", werr)
	}
	if len(r.hosts) != 0 {
		t.Error("dialled")
	}
}

// The lines pass through whatever login shell the account has, so they
// must hold nothing csh or fish reads inside single quotes.
func TestContainerLinesAreOneQuotedProgram(t *testing.T) {
	sh, _ := exec.LookPath("sh")
	wrapped := func(line string) string {
		return strings.TrimSuffix(strings.TrimPrefix(line, "sh -c "), " webssh ")
	}
	for _, program := range []string{wrapped(containerProbe), wrapped(containerShell), containerLogin, containerHangup} {
		body := strings.TrimSuffix(strings.TrimPrefix(program, "'"), "'")
		if len(body) != len(program)-2 || strings.ContainsAny(body, "'!\\\n") {
			t.Errorf("unsafe program %q", program)
		}
		if sh == "" {
			continue
		}
		if out, err := exec.Command(sh, "-n", "-c", body).CombinedOutput(); err != nil {
			t.Errorf("%v: %s", err, out)
		}
	}
}
