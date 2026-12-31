package hostops

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/hostops/servicemap"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

type mapSwitch bool

func (m mapSwitch) ServiceMapEnabled(context.Context) bool { return bool(m) }

func newMaps(t *testing.T, on bool) (*ServiceMaps, *fakeExec, *fakeAudit) {
	t.Helper()
	raw, err := os.ReadFile("servicemap/testdata/servers/edge-01.txt")
	if err != nil {
		t.Fatal(err)
	}
	e := &fakeExec{answer: func(string, string) (string, string, int, error) { return string(raw), "", 0, nil }}
	s, a := newSessions(), &fakeAudit{}
	s.add(1, "s1", Live{Exec: e, Host: "edge-01", Port: 22, Username: "root"})
	s.add(1, "s2", Live{Exec: e, Host: "EDGE-01", Port: 22, Username: "ops"})
	m := &ServiceMaps{Sessions: s, Switch: mapSwitch(on), Audit: a}
	m.Routes()
	return m, e, a
}

func runScan(t *testing.T, m *ServiceMaps, ctx context.Context, id string) protocol.ServiceMapResult {
	t.Helper()
	res, err := m.scan(ctx, nil, protocol.ServiceMapScan{SessionID: id})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestServiceMapScan(t *testing.T) {
	m, e, a := newMaps(t, true)
	res := runScan(t, m, asAlice(), "s1")
	var got servicemap.Map
	if err := json.Unmarshal(res.Map, &got); err != nil || !res.Success || got.Hostname != "edge-01" || len(got.Routes) != 5 {
		t.Fatalf("%v %v %+v", res.Success, err, got)
	}
	if e.lines[0] != `sh -c 'eval "$(cat)"'` || e.stdins[0] != servicemap.Program {
		t.Error("the fixed program did not run")
	}
	if len(a.events) != 2 || a.events[0] != "SERVICE_MAP_REQUESTED user=alice session_id=s1 host=edge-01 port=22 ssh_user=root" ||
		a.events[1] != "SERVICE_MAP_RESULT user=alice session_id=s1 outcome=completed sources=docker:ok,ports:ok,traefik:ok" {
		t.Errorf("audit %q", a.events)
	}
}

func TestServiceMapRenewsTheMachines(t *testing.T) {
	m, _, _ := newMaps(t, true)
	var asked []string
	m.Machines = func(owner int64, id string) { asked = append(asked, fmt.Sprint(owner, " ", id)) }
	runScan(t, m, asAlice(), "nobody")
	runScan(t, m, asAlice(), "s1")
	if len(asked) != 1 || asked[0] != "1 s1" {
		t.Errorf("asked %q", asked)
	}
}

func TestServiceMapNamesKnownServices(t *testing.T) {
	m, _, _ := newMaps(t, true)
	m.App = func(image string) string {
		if strings.HasPrefix(image, "gitea/gitea:") {
			return "gitea"
		}
		return ""
	}
	var got servicemap.Map
	if err := json.Unmarshal(runScan(t, m, asAlice(), "s1").Map, &got); err != nil {
		t.Fatal(err)
	}
	named := map[string]string{}
	for _, n := range got.Nodes {
		if n.App != "" {
			named[n.Name] = n.App
		}
	}
	if len(named) != 1 || named["gitea"] != "gitea" {
		t.Errorf("named %v", named)
	}
}

func TestServiceMapRefusals(t *testing.T) {
	m, e, a := newMaps(t, false)
	if res := runScan(t, m, asAlice(), "s1"); res.Success || res.Reason != "disabled" || len(e.calls()) != 0 || len(a.events) != 0 {
		t.Errorf("switched off %+v %v", res, e.calls())
	}
	m, e, _ = newMaps(t, true)
	bob := principal.With(context.Background(), principal.Principal{UserID: 2, SessionID: "b"})
	for name, res := range map[string]protocol.ServiceMapResult{"foreign": runScan(t, m, bob, "s1"), "unknown": runScan(t, m, asAlice(), "x"), "empty": runScan(t, m, asAlice(), "")} {
		if res.Success || res.Reason != "unavailable" {
			t.Errorf("%s session %+v", name, res)
		}
	}
	if len(e.calls()) != 0 {
		t.Error("a refused request reached the host")
	}
	if _, err := m.scan(context.Background(), nil, protocol.ServiceMapScan{SessionID: "s1"}); err == nil {
		t.Error("without a sign-in")
	}
	for range mapsPerMin {
		if res := runScan(t, m, asAlice(), "s1"); !res.Success {
			t.Fatalf("%+v", res)
		}
	}
	if res := runScan(t, m, asAlice(), "s1"); res.Reason != "rate_limited" {
		t.Errorf("over the rate %+v", res)
	}
}

// One host is read once at a time, whichever session asks.
func TestServiceMapBusy(t *testing.T) {
	m, e, _ := newMaps(t, true)
	e.release = make(chan struct{})
	first := make(chan protocol.ServiceMapResult, 1)
	go func() {
		res, _ := m.scan(asAlice(), nil, protocol.ServiceMapScan{SessionID: "s1"})
		first <- res
	}()
	for start := time.Now(); len(e.calls()) == 0; time.Sleep(time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatal("no scan started")
		}
	}
	if res := runScan(t, m, asAlice(), "s2"); res.Reason != "busy" {
		t.Errorf("second scan %+v", res)
	}
	close(e.release)
	if res := <-first; !res.Success {
		t.Errorf("first scan %+v", res)
	}
}

// One account cannot take the places of the others.
func TestServiceMapPlaces(t *testing.T) {
	m, _, _ := newMaps(t, true)
	first, second := m.place(1), m.place(1)
	if first == "" || second == "" || m.place(2) == "" {
		t.Fatal("no place")
	}
	if res := runScan(t, m, asAlice(), "s1"); res.Reason != "occupied" {
		t.Errorf("third scan of an account %+v", res)
	}
	m.busy.release(first)
	for range mapsAtOnce {
		m.slots <- struct{}{}
	}
	if res := runScan(t, m, asAlice(), "s1"); res.Reason != "occupied" {
		t.Errorf("all places taken %+v", res)
	}
	<-m.slots
	for range 2 {
		if res := runScan(t, m, asAlice(), "s1"); !res.Success {
			t.Errorf("a free place %+v", res)
		}
	}
}

type switchedOff struct{ asked int }

func (s *switchedOff) ServiceMapEnabled(context.Context) bool { s.asked++; return s.asked == 1 }

// A map that was still being read when the switch went off is not shown.
func TestServiceMapSwitchedOffMeanwhile(t *testing.T) {
	m, _, a := newMaps(t, true)
	m.Switch = &switchedOff{}
	if res := runScan(t, m, asAlice(), "s1"); res.Success || res.Reason != "disabled" || !strings.HasSuffix(a.events[len(a.events)-1], "outcome=disabled") {
		t.Errorf("%+v %q", res, a.events)
	}
}

func TestServiceMapFailures(t *testing.T) {
	for _, tc := range []struct {
		out  string
		err  error
		want string
	}{
		{"", fault.New(fault.ChannelRejected, ""), "resource_shortage"},
		{"", fault.New(fault.SSHProtocol, ""), "unavailable"},
		{"", fault.New(fault.Timeout, ""), "timeout"},
		{"This account is not available.\n", nil, "unsupported"},
	} {
		m, e, a := newMaps(t, true)
		e.answer = func(string, string) (string, string, int, error) { return tc.out, "", 1, tc.err }
		if res := runScan(t, m, asAlice(), "s1"); res.Success || res.Reason != tc.want {
			t.Errorf("want %s: %+v", tc.want, res)
		}
		if !strings.HasSuffix(a.events[len(a.events)-1], "outcome="+tc.want) {
			t.Errorf("audit %q", a.events)
		}
	}
	// What arrived before the deadline is shown and marked as incomplete.
	m, e, _ := newMaps(t, true)
	m.timeout = 50 * time.Millisecond
	full := e.answer
	e.answer = func(string, string) (string, string, int, error) {
		out, _, _, _ := full("", "")
		time.Sleep(4 * m.timeout)
		return out[:strings.Index(out, "@end ports")], "", -1, context.DeadlineExceeded
	}
	res := runScan(t, m, asAlice(), "s1")
	if !res.Success || !strings.Contains(string(res.Map), `"complete":false`) || !strings.Contains(string(res.Map), `"truncated"`) {
		t.Errorf("cut scan %v %s", res.Reason, res.Map)
	}
}
