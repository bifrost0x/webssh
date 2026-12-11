package hosts

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
)

type fakeKeyExchangeConn struct {
	kex, version string
	pq           bool
}

func (c fakeKeyExchangeConn) KeyExchange() string   { return c.kex }
func (c fakeKeyExchangeConn) PostQuantum() bool     { return c.pq }
func (c fakeKeyExchangeConn) ServerVersion() string { return c.version }

const classicVersion = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"

// storedVersion is classicVersion without the comment, which is server
// text and not stored.
const storedVersion = "SSH-2.0-OpenSSH_9.6p1"

// saveHost saves a password host of owner and returns its id and login.
func saveHost(t *testing.T, s *Service, owner int64, name, host string) (string, Login) {
	t.Helper()
	out, err := s.SaveProfile(t.Context(), owner, protocol.HostsProfileSave{Name: v(`"` + name + `"`), Host: v(`"` + host + `"`),
		Username: v(`"u"`), AuthType: v(`"password"`)})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Trim(field(t, out, "id"), `"`), Login{Host: host, Port: 22, User: "u"}
}

func storedKeyExchange(t *testing.T, s *Service, owner int64, id string) (KeyExchange, bool) {
	t.Helper()
	var stored jsontext.Value
	if err := s.DB.Read(t.Context(), func(tx *store.Tx) error {
		profiles, err := load(t.Context(), tx, profileTable, owner)
		if i := find(profiles, id); err == nil && i >= 0 {
			stored, _ = profiles[i].get(keyExchangeField)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return parseKeyExchange(stored)
}

func TestRecordKeyExchange(t *testing.T) {
	s := seeded(t, Legacy{})
	ctx := t.Context()
	id, login := saveHost(t, s, oracleUser, "Web", "web.example")
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	kx := KeyExchange{Method: "curve25519-sha256", ServerVersion: classicVersion + "\r\x00\x7f", CheckedAt: at}

	changed, err := s.RecordKeyExchange(ctx, oracleUser, id, login, kx)
	if err != nil || !changed {
		t.Fatalf("first connection not recorded: %v %v", changed, err)
	}
	got, ok := storedKeyExchange(t, s, oracleUser, id)
	if !ok || got.Method != kx.Method || got.PostQuantum || got.ServerVersion != storedVersion || !got.CheckedAt.Equal(at) {
		t.Fatalf("stored %+v %v", got, ok)
	}

	// The same exchange within a day is not written again, nor one that
	// differs only in the server version: a server could change it on
	// every connection.
	kx.CheckedAt = at.Add(time.Hour)
	if changed, err := s.RecordKeyExchange(ctx, oracleUser, id, login, kx); err != nil || changed {
		t.Fatalf("unchanged exchange written: %v %v", changed, err)
	}
	moved := kx
	moved.ServerVersion = "SSH-2.0-OpenSSH_9.7"
	if changed, err := s.RecordKeyExchange(ctx, oracleUser, id, login, moved); err != nil || changed {
		t.Fatalf("a new server version alone written at once: %v %v", changed, err)
	}
	// A day later it is, and a change at once.
	kx.CheckedAt = at.Add(KeyExchangeRefresh)
	if changed, _ := s.RecordKeyExchange(ctx, oracleUser, id, login, kx); !changed {
		t.Fatal("a day-old record was not renewed")
	}
	kx.Method, kx.PostQuantum, kx.CheckedAt = "mlkem768x25519-sha256", true, kx.CheckedAt.Add(time.Minute)
	if changed, _ := s.RecordKeyExchange(ctx, oracleUser, id, login, kx); !changed {
		t.Fatal("a new method was not recorded")
	}
	if got, _ := storedKeyExchange(t, s, oracleUser, id); !got.PostQuantum || got.Method != kx.Method {
		t.Fatalf("stored %+v", got)
	}

	// Another login, a missing host and an empty method write nothing.
	other := login
	other.User = "root"
	for _, c := range []struct {
		id    string
		login Login
		kx    KeyExchange
	}{
		{id, other, KeyExchange{Method: "curve25519-sha256", CheckedAt: at.Add(48 * time.Hour)}},
		{"missing", login, KeyExchange{Method: "curve25519-sha256", CheckedAt: at}},
		{id, login, KeyExchange{Method: "\x00", CheckedAt: at.Add(72 * time.Hour)}},
	} {
		if changed, err := s.RecordKeyExchange(ctx, oracleUser, c.id, c.login, c.kx); err != nil || changed {
			t.Errorf("%s %+v: written %v %v", c.id, c.login, changed, err)
		}
	}
}

// The member has no column: it lives in legacy_extra, the hosts schema
// keeps the version and the columns the previous release knows, and that
// release reads the row with its own column list.
func TestKeyExchangeKeepsTheSchemaOfThePreviousRelease(t *testing.T) {
	if n := len(Schema().Migrations); n != 2 {
		t.Fatalf("hosts schema has %d migrations; the previous release refuses a database past version 2", n)
	}
	previousColumns := []string{
		"id", "name", "host", "port", "username", "auth_type", "key_id",
		"jump_host_id", "socks_proxy_id", "startup_mode", "startup_commands",
		"command_id", "command_set_id", "parameters_override", "use_tmux",
		"herdr", "use_herdr", "group", "favorite", "created_at", "updated_at",
		"sort_order", "platform_icon", "detected_platform", "greeting_platform",
		"detected_services", "services_checked_at", "detected_maintenance",
		"detected_family", "detected_os_id", "detected_os_version",
		"detected_virt", "detected_container_access", "detected_guests",
		"detected_graphical", "detection_state", "platform_checked_at",
		"role_override", "authenticated_greeting", "legacy_algorithms",
	}
	if !slices.Equal(profileTable.fields, previousColumns) {
		t.Fatalf("profile columns changed: %v", profileTable.fields)
	}
	s := seeded(t, Legacy{})
	ctx := t.Context()
	id, login := saveHost(t, s, oracleUser, "Web", "web.example")
	if _, err := s.RecordKeyExchange(ctx, oracleUser, id, login, KeyExchange{Method: "curve25519-sha256",
		ServerVersion: classicVersion, CheckedAt: time.Unix(1765400000, 0)}); err != nil {
		t.Fatal(err)
	}
	var extra string
	if err := s.DB.Read(ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT legacy_extra FROM hosts_profiles WHERE user_id = ? AND "id" = ?`,
			oracleUser, `"`+id+`"`).Scan(&extra)
	}); err != nil {
		t.Fatal(err)
	}
	want := `{"key_exchange":{"method":"curve25519-sha256","post_quantum":false,"server_version":"` + storedVersion + `","checked_at":1765400000.0}}`
	if extra != want {
		t.Fatalf("legacy_extra = %s", extra)
	}
	previous := table{"hosts_profiles", previousColumns}
	if err := s.DB.Read(ctx, func(tx *store.Tx) error {
		profiles, err := load(ctx, tx, previous, oracleUser)
		if err != nil {
			return err
		}
		if i := find(profiles, id); i < 0 || !profiles[i].has(keyExchangeField) {
			t.Fatal("the previous column list does not read the member")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// An edit keeps the key exchange while the route stays, and drops it with
// a new address: that is another connection.
func TestKeyExchangeFollowsTheRoute(t *testing.T) {
	s := seeded(t, Legacy{})
	ctx := t.Context()
	id, login := saveHost(t, s, oracleUser, "Web", "web.example")
	if _, err := s.RecordKeyExchange(ctx, oracleUser, id, login, KeyExchange{Method: "curve25519-sha256", CheckedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	edit := protocol.HostsProfileSave{ID: v(`"` + id + `"`), Name: v(`"Web 2"`), Host: v(`"web.example"`), Username: v(`"u"`), AuthType: v(`"password"`)}
	if _, err := s.SaveProfile(ctx, oracleUser, edit); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedKeyExchange(t, s, oracleUser, id); !ok {
		t.Fatal("a rename dropped the key exchange")
	}
	edit.Host = v(`"other.example"`)
	if _, err := s.SaveProfile(ctx, oracleUser, edit); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedKeyExchange(t, s, oracleUser, id); ok {
		t.Fatal("a new address kept the key exchange")
	}
}

func TestKeyExchangeRecorder(t *testing.T) {
	s := seeded(t, Legacy{})
	id, _ := saveHost(t, s, oracleUser, "Web", "web.example")
	rec := &KeyExchangeRecorder{Hosts: s}
	target := client.Target{Owner: oracleUser, Hop: client.Hop{Host: "web.example", Port: 22, User: "u"},
		Display: client.Display{ProfileID: id}}
	conn := fakeKeyExchangeConn{kex: "curve25519-sha256", version: classicVersion}

	gateway := target
	gateway.Variant = &client.Variant{Relay: true}
	quick := target
	quick.Display.ProfileID = ""
	rec.Connected(gateway, conn)
	rec.Connected(quick, conn)
	rec.Connected(target, fakeKeyExchangeConn{})
	if err := rec.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := storedKeyExchange(t, s, oracleUser, id); ok {
		t.Fatal("a gateway, quick or unknown exchange was recorded")
	}

	rec = &KeyExchangeRecorder{Hosts: s}
	rec.Connected(target, conn)
	if err := rec.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, ok := storedKeyExchange(t, s, oracleUser, id); !ok || got.Method != "curve25519-sha256" {
		t.Fatalf("not recorded: %+v", got)
	}
	// After Shutdown nothing is queued and no writer starts.
	rec.Connected(target, fakeKeyExchangeConn{kex: "mlkem768x25519-sha256", pq: true})
	rec.mu.Lock()
	queued := len(rec.pending)
	rec.mu.Unlock()
	if queued != 0 {
		t.Fatal("queued after Shutdown")
	}
	if err := rec.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, _ := storedKeyExchange(t, s, oracleUser, id); got.PostQuantum {
		t.Fatal("recorded after Shutdown")
	}
}

// An automation run connects to many saved hosts of one user at once.
// Every one is recorded, by one writer for the user, and a host connected
// twice keeps the newer result. The comment of the identification line is
// server text and is not stored.
func TestKeyExchangeRecorderKeepsABurst(t *testing.T) {
	s := seeded(t, Legacy{})
	const count = 40
	ids := make([]string, count)
	for i := range ids {
		ids[i], _ = saveHost(t, s, oracleUser, fmt.Sprintf("Host %d", i), fmt.Sprintf("h%d.example", i))
	}
	rec := &KeyExchangeRecorder{Hosts: s}
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			rec.Connected(client.Target{Owner: oracleUser, Hop: client.Hop{Host: fmt.Sprintf("h%d.example", i), Port: 22, User: "u"},
				Display: client.Display{ProfileID: id}}, fakeKeyExchangeConn{kex: "curve25519-sha256", version: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3 contact admin@example.com"})
		})
	}
	wg.Wait()
	rec.Connected(client.Target{Owner: oracleUser, Hop: client.Hop{Host: "h0.example", Port: 22, User: "u"},
		Display: client.Display{ProfileID: ids[0]}}, fakeKeyExchangeConn{kex: "mlkem768x25519-sha256", pq: true, version: "SSH-2.0-OpenSSH_10.0"})
	if err := rec.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i, id := range ids {
		got, ok := storedKeyExchange(t, s, oracleUser, id)
		if !ok {
			t.Fatalf("host %d not recorded", i)
		}
		if i > 0 && got.ServerVersion != "SSH-2.0-OpenSSH_9.2p1" {
			t.Fatalf("host %d: version %q", i, got.ServerVersion)
		}
	}
	if got, _ := storedKeyExchange(t, s, oracleUser, ids[0]); !got.PostQuantum {
		t.Fatalf("host 0 kept the older result: %+v", got)
	}
	if len(rec.pending) != 0 {
		t.Fatalf("writers left: %v", rec.pending)
	}
}

// A storage failure is logged and never reaches the caller.
func TestKeyExchangeRecorderSurvivesAClosedStore(t *testing.T) {
	s := seeded(t, Legacy{})
	id, _ := saveHost(t, s, oracleUser, "Web", "web.example")
	if err := s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	rec := &KeyExchangeRecorder{Hosts: s, Log: slog.New(slog.DiscardHandler)}
	rec.Connected(client.Target{Owner: oracleUser, Hop: client.Hop{Host: "web.example", Port: 22, User: "u"},
		Display: client.Display{ProfileID: id}}, fakeKeyExchangeConn{kex: "curve25519-sha256"})
	if err := rec.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestKeyExchangeCause(t *testing.T) {
	for _, c := range []struct {
		method, version, want string
	}{
		{"mlkem768x25519-sha256", "SSH-2.0-OpenSSH_10.0", CauseJumpHost},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", CauseSntrupOnly},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_8.5", CauseSntrupOnly},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_9.8p1", CauseSntrupOnly},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3", CauseOldOpenSSH},
		{"ecdh-sha2-nistp256", "SSH-2.0-OpenSSH_7.4", CauseOldOpenSSH},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_9.9", CauseServerConfig},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_10.2", CauseServerConfig},
		{"curve25519-sha256", "SSH-2.0-OpenSSH_for_Windows_9.5", CauseSntrupOnly},
		{"curve25519-sha256", "SSH-2.0-dropbear_2024.86", CauseOther},
		{"curve25519-sha256", "SSH-2.0-Cisco-1.25", CauseOther},
		{"curve25519-sha256", "", CauseOther},
	} {
		if got := KeyExchangeCause(KeyExchange{Method: c.method, ServerVersion: c.version}); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.method, c.version, got, c.want)
		}
	}
}

func TestKeyExchangeReport(t *testing.T) {
	s := seeded(t, Legacy{})
	ctx := t.Context()
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	old, oldLogin := saveHost(t, s, oracleUser, "Old", "old.example")
	pq, pqLogin := saveHost(t, s, oracleUser, "New", "new.example")
	_, _ = saveHost(t, s, oracleUser, "Never", "never.example")
	other, otherLogin := saveHost(t, s, 7, "Router", "router.example")
	same, sameLogin := saveHost(t, s, 7, "Switch", "switch.example")
	later := at.Add(time.Hour)
	for _, c := range []struct {
		owner int64
		id    string
		login Login
		kx    KeyExchange
	}{
		{oracleUser, old, oldLogin, KeyExchange{Method: "curve25519-sha256", ServerVersion: "SSH-2.0-OpenSSH_8.2p1", CheckedAt: at}},
		{oracleUser, pq, pqLogin, KeyExchange{Method: "mlkem768x25519-sha256", PostQuantum: true, ServerVersion: "SSH-2.0-OpenSSH_10.0", CheckedAt: at}},
		{7, other, otherLogin, KeyExchange{Method: "curve25519-sha256", ServerVersion: "SSH-2.0-dropbear", CheckedAt: at}},
		{7, same, sameLogin, KeyExchange{Method: "curve25519-sha256", ServerVersion: "SSH-2.0-dropbear", CheckedAt: later}},
	} {
		if _, err := s.RecordKeyExchange(ctx, c.owner, c.id, c.login, c.kx); err != nil {
			t.Fatal(err)
		}
	}
	report, err := s.KeyExchangeReport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if report.PostQuantum != 1 || report.ClassicalHosts != 3 || report.Truncated || len(report.Classical) != 2 {
		t.Fatalf("report %+v", report)
	}
	// Two hosts of user 7 share a server version: one group, listed first.
	first, second := report.Classical[0], report.Classical[1]
	if first.Hosts != 2 || first.ServerVersion != "SSH-2.0-dropbear" || first.Cause != CauseOther || !first.LastCheckedAt.Equal(later) {
		t.Errorf("first %+v", first)
	}
	if second.Hosts != 1 || second.Method != "curve25519-sha256" || second.Cause != CauseOldOpenSSH || !second.LastCheckedAt.Equal(at) {
		t.Errorf("second %+v", second)
	}

	h := &KeyExchangeHTTP{Service: s, Enabled: true}
	mux := http.NewServeMux()
	h.Register(mux)
	get := func(p *principal.Principal) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/admin/api/key-exchanges", nil)
		if p != nil {
			r = r.WithContext(principal.With(r.Context(), *p))
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	for _, p := range []*principal.Principal{nil, {UserID: 3, SessionID: "s"}, {UserID: 3, SessionID: "s", IsAdmin: true, Recovery: true}} {
		if w := get(p); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Errorf("%+v: %d %s", p, w.Code, w.Body)
		}
	}
	w := get(&principal.Principal{UserID: 1, SessionID: "s", IsAdmin: true})
	var body struct {
		Groups []struct {
			Hosts         int    `json:"hosts"`
			Cause         string `json:"cause"`
			LastCheckedOn string `json:"last_checked_on"`
		} `json:"groups"`
		ClassicalHosts   int `json:"classical_hosts"`
		PostQuantumHosts int `json:"post_quantum_hosts"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		t.Fatalf("admin: %d %s", w.Code, w.Body)
	}
	if len(body.Groups) != 2 || body.Groups[0].Hosts != 2 || body.ClassicalHosts != 3 || body.PostQuantumHosts != 1 ||
		body.Groups[1].LastCheckedOn != "2026-12-11" || body.Groups[1].Cause != CauseOldOpenSSH {
		t.Fatalf("admin body %s", w.Body)
	}
	// Administrators do not see other users' saved hosts anywhere else, so
	// the report names no user, host name or address.
	for _, leaked := range []string{"alice", "bob", "Router", "router.example", "old.example", "user_id", "profile_id", `"name"`, `"host"`} {
		if strings.Contains(w.Body.String(), leaked) {
			t.Errorf("report contains %q: %s", leaked, w.Body)
		}
	}
	h.Enabled = false
	if w := get(&principal.Principal{UserID: 1, SessionID: "s", IsAdmin: true}); w.Code != http.StatusNotFound {
		t.Fatalf("admin panel off: %d", w.Code)
	}
}

// Only the protocol and software version of the identification line are
// kept, in a conservative form; the rest is server text.
func TestKeyExchangeKeepsOnlyTheSoftwareVersion(t *testing.T) {
	for line, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13":           "SSH-2.0-OpenSSH_9.6p1",
		"SSH-2.0-OpenSSH_for_Windows_9.5":                  "SSH-2.0-OpenSSH_for_Windows_9.5",
		"SSH-2.0-dropbear_2025.88\r":                       "SSH-2.0-dropbear_2025.88",
		"SSH-2.0-X\tsee evil.example":                      "SSH-2.0-X",
		"SSH-2.0-Your/WebSSH/needs/an/update":              "SSH-2.0-Your",
		"Please update at evil.example SSH-2.0-OpenSSH_10": "",
		"": "",
	} {
		if got := (KeyExchange{Method: "m", ServerVersion: line}).clean().ServerVersion; got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	if _, ok := parseKeyExchange(jsontext.Value(`{"method":"m","post_quantum":false,"server_version":"SSH-2.0-X comment","checked_at":1}`)); ok {
		t.Error("stored comment accepted")
	}
}

func TestParseKeyExchangeRefusesOtherValues(t *testing.T) {
	for _, bad := range []string{`null`, `"x"`, `{}`, `{"method":"","post_quantum":false,"server_version":"","checked_at":1}`,
		`{"method":"a","post_quantum":"no","server_version":"","checked_at":1}`,
		`{"method":"a","post_quantum":false,"server_version":"\u0001","checked_at":1}`,
		`{"method":"a","post_quantum":false,"server_version":"","checked_at":-1}`} {
		if _, ok := parseKeyExchange(jsontext.Value(bad)); ok {
			t.Errorf("accepted %s", bad)
		}
	}
}
