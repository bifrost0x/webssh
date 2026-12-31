package hosts

import (
	json "encoding/json/v2"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// clusterAnswer has the shape of pvesh on Proxmox VE 9: the machines of
// every node, templates and fields that are not kept included.
const clusterAnswer = "pve01.example.lan\n" + `[
 {"id":"qemu/120","type":"qemu","vmid":120,"name":"win11","status":"stopped","node":"pve01","template":0,"maxmem":8589934592},
 {"id":"lxc/101","type":"lxc","vmid":101,"name":"nextcloud","status":"running","node":"pve01","template":0,"tags":"10.0.0.5;web","cpu":0.01},
 {"id":"lxc/102","type":"lxc","vmid":102,"name":"<b>x</b>","status":"paused","node":"pve01"},
 {"id":"lxc/103","type":"lxc","vmid":103,"status":"stopped","node":"pve01","template":0},
 {"id":"lxc/201","type":"lxc","vmid":201,"name":"other-node","status":"running","node":"pve02","template":0},
 {"id":"lxc/999","type":"lxc","vmid":999,"name":"tmpl","status":"stopped","node":"pve01","template":1},
 {"id":"lxc/7","type":"lxc","vmid":7,"name":"low","status":"running","node":"pve01","template":0},
 {"id":"x/104","type":"openvz","vmid":104,"name":"old","status":"running","node":"pve01","template":0}]`

func TestParseGuests(t *testing.T) {
	got, err := parseGuests([]byte(clusterAnswer))
	want := []Guest{{VMID: 101, Type: "lxc", Name: "nextcloud", Status: "running"}, {VMID: 102, Type: "lxc", Status: "unknown"},
		{VMID: 103, Type: "lxc", Status: "stopped"}, {VMID: 120, Type: "qemu", Name: "win11", Status: "stopped"}}
	if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := parseGuests([]byte("pve01\n[]\n")); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("a node without machines: %v, %v", got, err)
	}
	for _, bad := range []string{"", "pve01", "\n[]", "pve01\nnull", "pve01\n{}", "pve01\n[{\"vmid\":101", "Welcome\nto the menu"} {
		if got, err := parseGuests([]byte(bad)); err == nil {
			t.Errorf("%q: accepted as %v", bad, got)
		}
	}
	var rows []string
	for i := range maxGuests + 50 {
		rows = append(rows, fmt.Sprintf(`{"type":"lxc","vmid":%d,"status":"running","node":"n"}`, 1000-i))
	}
	if got, _ := parseGuests([]byte("n\n[" + strings.Join(rows, ",") + "]")); len(got) != maxGuests || got[0].VMID >= got[1].VMID {
		t.Fatalf("%d machines kept", len(got))
	}
}

func FuzzParseGuests(f *testing.F) {
	f.Add([]byte(clusterAnswer))
	f.Add([]byte(clusterAnswer + "\n" + nicsMark + "\n" + nicAnswer))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := parseGuests(b)
		if err != nil {
			return
		}
		raw, err := json.Marshal(guestList{Items: got})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := storedGuests(raw); !ok {
			t.Fatalf("a parsed list is not valid when stored: %s", raw)
		}
	})
}

func proxmoxHost(extra string) string {
	return strings.Replace(savedHost("pve", `,"detected_platform":"proxmox","detection_state":"detected","platform_checked_at":`+
		jsonFloat(float64(time.Now().Unix()))+extra), `"username":"ops"`, `"username":"root"`, 1)
}

func (f *detectFixture) connectRoot(t *testing.T, conn *fakeDetectConn) {
	t.Helper()
	conn.version, conn.done = "SSH-2.0-OpenSSH_10.0p2 Debian-7", make(chan struct{})
	f.d.Connected(t.Context(), client.Target{Owner: oracleUser, Hop: client.Hop{Host: "pve.lan", Port: 22, User: "root"},
		Display: client.Display{ProfileID: "pve"}}, conn)
	f.d.wg.Wait()
}

func (f *detectFixture) vmids(t *testing.T) string {
	t.Helper()
	list, ok := f.profile(t, "pve")[guestsField].(map[string]any)
	if !ok {
		return "none"
	}
	var out []string
	for _, item := range list["items"].([]any) {
		out = append(out, fmt.Sprint(item.(map[string]any)["vmid"]))
	}
	return strings.Join(out, ",")
}

func TestDetectorReadsTheGuestsOnEveryConnection(t *testing.T) {
	f := newDetectFixture(t, proxmoxHost(""))
	f.connectRoot(t, &fakeDetectConn{guests: answer(clusterAnswer, 0)})
	if got := f.vmids(t); got != "101,102,103,120" {
		t.Fatalf("stored %s", got)
	}
	last := f.events[len(f.events)-1]
	if p, ok := last.payload.(protocol.DiscoveryPlatform); !ok || p.ProfileID != "pve" {
		t.Fatalf("events %+v", f.events)
	}
	// A failed read keeps the list and its time.
	before := fmt.Sprint(f.profile(t, "pve")[guestsField])
	for _, c := range []*fakeDetectConn{{guests: answer(clusterAnswer, 255)}, {guests: answer("menu", 0)},
		{guests: answer(clusterAnswer+strings.Repeat(" ", maxGuestsOutput), 0)}} {
		f.connectRoot(t, c)
		if after := fmt.Sprint(f.profile(t, "pve")[guestsField]); after != before {
			t.Fatalf("a failed read changed the list: %s", after)
		}
	}
	f.connectRoot(t, &fakeDetectConn{guests: answer("pve01\n[]", 0)})
	if got := f.vmids(t); got != "" {
		t.Fatalf("machines that are gone stayed: %s", got)
	}
}

// A reading of the service map renews the list, and nothing else.
func TestMachinesReadsOnlyTheGuests(t *testing.T) {
	f := newDetectFixture(t, proxmoxHost(storedList))
	login := Login{Host: "pve.lan", Port: 22, User: "root"}
	conn := &fakeDetectConn{guests: answer(clusterAnswer, 0), done: make(chan struct{})}
	f.d.Machines(t.Context(), oracleUser, "pve", login, conn)
	f.d.wg.Wait()
	if got := f.vmids(t); got != "101,102,103,120" || len(conn.ran()) != 1 {
		t.Fatalf("stored %s after %d commands", got, len(conn.ran()))
	}
	for name, run := range map[string]func(c *fakeDetectConn){
		"another account": func(c *fakeDetectConn) { f.d.Machines(t.Context(), oracleUser+1, "pve", login, c) },
		"another login": func(c *fakeDetectConn) {
			f.d.Machines(t.Context(), oracleUser, "pve", Login{Host: "pve.lan", Port: 22, User: "ops"}, c)
		},
		"no saved host": func(c *fakeDetectConn) { f.d.Machines(t.Context(), oracleUser, "", login, c) },
	} {
		c := &fakeDetectConn{guests: answer(clusterAnswer, 0), done: make(chan struct{})}
		run(c)
		f.d.wg.Wait()
		if len(c.ran()) != 0 {
			t.Errorf("%s: ran %v", name, c.ran())
		}
	}
}

func TestDetectorReadsNoGuestsElsewhere(t *testing.T) {
	for name, host := range map[string]string{
		"manual icon":    proxmoxHost(`,"platform_icon":"proxmox"`),
		"other platform": strings.Replace(proxmoxHost(""), `"detected_platform":"proxmox"`, `"detected_platform":"debian"`, 1),
	} {
		f := newDetectFixture(t, host)
		conn := &fakeDetectConn{guests: answer(clusterAnswer, 0)}
		f.connectRoot(t, conn)
		if got := conn.ran(); len(got) != 0 {
			t.Errorf("%s: ran %v", name, got)
		}
	}
	f := newDetectFixture(t, strings.Replace(proxmoxHost(""), `"username":"root"`, `"username":"ops"`, 1))
	conn := &fakeDetectConn{version: "SSH-2.0-OpenSSH_10.0", guests: answer(clusterAnswer, 0)}
	f.run(t, "pve", conn)
	if got := conn.ran(); len(got) != 0 {
		t.Errorf("login without root: ran %v", got)
	}
}

const storedList = `,"guests":{"checked_at":1765400000.5,"items":[{"vmid":101,"type":"lxc","name":"nextcloud","status":"running"},` +
	`{"vmid":120,"type":"qemu","name":"win11","status":"stopped"}]}`

// The list belongs to one login on one host and to a detected Proxmox node.
func TestGuestsStayWithTheEndpoint(t *testing.T) {
	save := func(f *detectFixture, user, name string) {
		t.Helper()
		if _, err := f.s.SaveProfile(t.Context(), oracleUser, protocol.HostsProfileSave{ID: v(`"pve"`), Name: v(`"` + name + `"`),
			Host: v(`"pve.lan"`), Username: v(`"` + user + `"`), AuthType: v(`"password"`)}); err != nil {
			t.Fatal(err)
		}
	}
	f := newDetectFixture(t, proxmoxHost(storedList))
	save(f, "root", "renamed")
	if got := f.vmids(t); got != "101,120" {
		t.Fatalf("after a new name: %s", got)
	}
	save(f, "admin", "renamed")
	if got := f.vmids(t); got != "none" {
		t.Fatalf("after another login: %s", got)
	}

	f = newDetectFixture(t, proxmoxHost(storedList))
	login := Login{Host: "pve.lan", Port: 22, User: "root"}
	if ok, err := f.s.CacheIdentity(t.Context(), oracleUser, "pve", login, Identity{State: StateDetected, Platform: "debian"}, time.Now(), false); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if got := f.vmids(t); got != "none" {
		t.Fatalf("after another system was detected: %s", got)
	}

	if f = newDetectFixture(t, proxmoxHost(`,"guests":{"checked_at":1,"items":[{"vmid":101,"type":"lxc","name":"a;b","status":"running"}]}`)); f.vmids(t) != "none" {
		t.Fatal("a stored list with an invalid name was served")
	}
}

func TestGuestName(t *testing.T) {
	f := newDetectFixture(t, proxmoxHost(storedList), savedHost("plain", ""))
	for _, c := range []struct {
		owner int64
		id    string
		vmid  int
		name  string
		code  fault.Code
	}{
		{oracleUser, "pve", 101, "nextcloud", ""},
		{oracleUser, "pve", 555, "", ""}, // created since the last connection
		{oracleUser, "pve", 120, "", fault.InvalidValue},
		{oracleUser, "pve", 99, "", fault.InvalidValue},
		{oracleUser, "pve", -101, "", fault.InvalidValue},
		{oracleUser, "pve", protocol.ContainerGuest, "", fault.InvalidValue},
		{oracleUser, "plain", 101, "", fault.InvalidValue},
		{oracleUser + 1, "pve", 101, "", fault.NotFound},
	} {
		name, err := f.s.GuestName(t.Context(), c.owner, c.id, c.vmid)
		code := fault.Code("")
		if err != nil {
			code = fault.CodeOf(err)
		}
		if name != c.name || code != c.code {
			t.Errorf("%+v: %q %v", c, name, err)
		}
	}
}

// Like the key exchange, the list gives up its room to what the user saves.
func TestGuestsNeverBlockAUserWrite(t *testing.T) {
	plain := newDetectFixture(t, proxmoxHost(""))
	if _, err := plain.s.SaveProfile(t.Context(), oracleUser, plainHost("New")); err != nil {
		t.Fatal(err)
	}
	limit := documentSize(profileKind, storedStores(t, plain.s, oracleUser)[profileKind.key], true)

	f := newDetectFixture(t, proxmoxHost(""))
	var guests []Guest
	for i := range maxGuests {
		guests = append(guests, Guest{VMID: 100 + i, Type: "lxc", Name: strings.Repeat("n", 60), Status: "running"})
	}
	login := Login{Host: "pve.lan", Port: 22, User: "root"}
	if err := f.s.cacheGuests(t.Context(), oracleUser, "pve", login, guests, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.s.Limits.StoreMaxBytes = limit
	if _, err := f.s.SaveProfile(t.Context(), oracleUser, plainHost("New")); err != nil {
		t.Fatalf("a save that fits without the list was refused: %v", err)
	}
	if got := f.vmids(t); got != "none" {
		t.Fatalf("list kept over the limit: %s", got)
	}
	if err := f.s.cacheGuests(t.Context(), oracleUser, "pve", login, guests, time.Now()); !isQuota(err) {
		t.Fatalf("a list without room: %v", err)
	}
}

func TestGuestsAreNotExported(t *testing.T) {
	for _, field := range exportFields {
		if field == guestsField {
			t.Fatal("the machine list is part of the host export")
		}
	}
}
