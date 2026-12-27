package sharing

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

const (
	owner     int64 = 1
	recipient int64 = 2
	stranger  int64 = 3
)

type memory map[int64]jsontext.Value

func (m memory) HostShares(context.Context) (map[int64]jsontext.Value, error) { return m, nil }

func (m memory) ChangeHostShares(_ context.Context, id int64, change func(jsontext.Value) (jsontext.Value, error)) error {
	next, err := change(m[id])
	if err == nil {
		m[id] = next
	}
	return err
}

type fakes struct {
	hosts    map[string]Host
	accounts map[int64]Account
	refuse   error
	fail     error
	events   []string
	changed  int
	on       bool
	now      time.Time
}

func (f *fakes) Host(_ context.Context, id int64, hostID string) (Host, error) {
	h, ok := f.hosts[hostID]
	switch {
	case f.fail != nil:
		return Host{}, f.fail
	case !ok || id != owner:
		return Host{}, fault.New(fault.NotFound, "Profile not found")
	}
	return h, nil
}

func (f *fakes) CheckShareable(context.Context, int64, string) error { return f.refuse }

func (f *fakes) ByID(_ context.Context, id int64) (Account, error) {
	a, ok := f.accounts[id]
	if !ok {
		return Account{}, fault.New(fault.NotFound, "")
	}
	return a, nil
}

func (f *fakes) ByName(_ context.Context, name string) (Account, error) {
	for _, a := range f.accounts {
		if a.Username == name {
			return a, nil
		}
	}
	return Account{}, fault.New(fault.NotFound, "")
}

func (f *fakes) Security(event string, kv ...any) {
	f.events = append(f.events, event+" "+fmt.Sprint(kv...))
}

func setup() (*Service, *fakes) {
	f := &fakes{on: true, now: time.Unix(1_800_000_000, 0),
		hosts: map[string]Host{"h1": {Name: "Box", Address: "box.example", Port: 22, Username: "root", Target: "t1"}},
		accounts: map[int64]Account{owner: {owner, "olivia", true}, recipient: {recipient, "rene", true},
			stranger: {stranger, "sam", true}, 4: {4, "locked", false}}}
	return &Service{Store: memory{}, Hosts: f, Accounts: f, Audit: f, Now: func() time.Time { return f.now },
		Enabled: func(context.Context) (bool, error) { return f.on, nil }, Changed: func(context.Context) { f.changed++ }}, f
}

func give(t *testing.T, s *Service, days int) Share {
	t.Helper()
	sh, err := s.Give(t.Context(), principaltest.User(owner), "h1", "rene", days)
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

func TestUseHoldsOnlyForTheRecipientAndTheSharedTarget(t *testing.T) {
	s, f := setup()
	sh := give(t, s, 7)
	use := func(user int64) error { _, err := s.Use(t.Context(), user, sh.ID); return err }
	if g, err := s.Use(t.Context(), recipient, sh.ID); err != nil || g != (Grant{owner, "olivia", "h1", "t1"}) {
		t.Fatalf("grant %+v %v", g, err)
	}
	for _, id := range []int64{owner, stranger} {
		if err := use(id); !fault.Is(err, fault.NotFound) {
			t.Errorf("account %d: %v", id, err)
		}
	}
	foreign := use(stranger)
	if _, err := s.Use(t.Context(), stranger, "guess"); err.Error() != foreign.Error() {
		t.Errorf("a foreign share reads %q, a missing one %q", foreign, err)
	}

	f.hosts["h1"] = Host{Name: "Box", Address: "elsewhere.example", Port: 22, Username: "root", Target: "t2"}
	if err := use(recipient); !fault.Is(err, fault.Conflict) {
		t.Errorf("changed host: %v", err)
	}
	if got, _ := s.Received(t.Context(), recipient); len(got) != 1 || got[0].State != StateChanged || got[0].Address != "" {
		t.Errorf("the recipient sees %+v of the new target", got)
	}
	f.hosts["h1"] = Host{Address: "box.example", Port: 22, Username: "root", Target: "t1"}

	f.accounts[owner] = Account{owner, "olivia", false}
	if err := use(recipient); !fault.Is(err, fault.NotFound) {
		t.Errorf("locked owner: %v", err)
	}
	f.accounts[owner] = Account{owner, "olivia", true}

	f.on = false
	if err := use(recipient); !fault.Is(err, fault.NotAvailable) {
		t.Errorf("switched off: %v", err)
	}
	f.on = true

	f.now = f.now.AddDate(0, 0, 7)
	if err := use(recipient); !fault.Is(err, fault.NotFound) || fault.ReasonOf(err) != "host_share_expired" {
		t.Errorf("after its last day: %v", err)
	}
	if err := use(owner); fault.ReasonOf(err) != "host_share_missing" {
		t.Errorf("another account learns that the share expired: %v", err)
	}
	if got, _ := s.Received(t.Context(), recipient); len(got) != 0 {
		t.Errorf("the recipient still sees %+v", got)
	}
	if got, _ := s.Given(t.Context(), owner); len(got) != 1 || got[0].State != StateExpired {
		t.Errorf("the owner sees %+v", got)
	}
	if again := give(t, s, 0); again.ID == sh.ID || again.State != StateActive {
		t.Errorf("sharing again gave %+v", again)
	}
	if got, _ := s.Given(t.Context(), owner); len(got) != 1 {
		t.Errorf("the ended share was not replaced: %+v", got)
	}
}

func TestHoldsKeepsTheQuestionOpenOnStorageErrors(t *testing.T) {
	s, f := setup()
	sh := give(t, s, 0)
	f.fail = fault.Wrap(fault.StorageError, errors.New("disk"), "")
	if ended, err := s.Holds(t.Context(), recipient, sh.ID); ended != nil || err == nil {
		t.Errorf("storage error: %v %v", ended, err)
	}
	f.fail = nil
	if ended, err := s.Holds(t.Context(), recipient, sh.ID); ended != nil || err != nil {
		t.Errorf("held share: %v %v", ended, err)
	}
	delete(f.hosts, "h1")
	if ended, err := s.Holds(t.Context(), recipient, sh.ID); fault.ReasonOf(ended) != "host_share_missing" || err != nil {
		t.Errorf("deleted host: %v %v", ended, err)
	}
}

func TestGiveRefusals(t *testing.T) {
	s, f := setup()
	p := principaltest.User(owner)
	try := func(p principal.Principal, host, name string, days int) fault.Code {
		_, err := s.Give(t.Context(), p, host, name, days)
		return fault.CodeOf(err)
	}
	for _, name := range []string{"olivia", "nobody", "locked", ""} {
		if got := try(p, "h1", name, 1); got != fault.InvalidValue {
			t.Errorf("recipient %q: %s", name, got)
		}
	}
	for _, days := range []int{-1, 366} {
		if got := try(p, "h1", "rene", days); got != fault.InvalidValue {
			t.Errorf("%d days: %s", days, got)
		}
	}
	if got := try(principaltest.User(stranger), "h1", "rene", 1); got != fault.NotFound {
		t.Errorf("a host of another account: %s", got)
	}
	f.refuse = fault.New(fault.Conflict, "no saved password")
	if got := try(p, "h1", "rene", 1); got != fault.Conflict {
		t.Errorf("host that needs its owner: %s", got)
	}
	f.refuse = nil
	f.on = false
	if got := try(p, "h1", "rene", 1); got != fault.NotAvailable {
		t.Errorf("switched off: %s", got)
	}
	f.on = true
	give(t, s, 1)
	if got := try(p, "h1", "rene", 1); got != fault.Conflict {
		t.Errorf("shared twice: %s", got)
	}
	for i := range maxShares {
		id := fmt.Sprint("x", i)
		f.hosts[id] = Host{Target: id}
		want := fault.Code("")
		if i == maxShares-1 {
			want = fault.QuotaExceeded
		}
		if got := try(p, id, "rene", 0); got != want {
			t.Fatalf("share %d: %q", i+2, got)
		}
	}
	// The owner sees no share of a host they deleted, so it must not count.
	delete(f.hosts, "x0")
	if got := try(p, fmt.Sprint("x", maxShares-1), "rene", 0); got != "" {
		t.Errorf("after a shared host was deleted: %q", got)
	}
	if given, err := s.Given(t.Context(), owner); err != nil || len(given) != maxShares {
		t.Errorf("%d shares, %v", len(given), err)
	}
}

func TestEndIsForOwnerRecipientAndAdministrator(t *testing.T) {
	s, f := setup()
	for _, tc := range []struct {
		p     principal.Principal
		admin bool
		ok    bool
	}{
		{principaltest.User(stranger), false, false},
		{principaltest.User(stranger), true, false},
		{principaltest.Admin(stranger), false, false},
		{principaltest.Admin(stranger), true, true},
		{principaltest.User(recipient), false, true},
		{principaltest.User(owner), false, true},
	} {
		s.Store = memory{}
		sh := give(t, s, 0)
		f.on, f.changed = false, 0 // ending works while sharing is off
		err := s.End(t.Context(), tc.p, sh.ID, tc.admin)
		f.on = true
		if (err == nil) != tc.ok || (f.changed == 1) != tc.ok {
			t.Errorf("%s admin=%v: %v, sessions checked %d times", tc.p.Username, tc.admin, err, f.changed)
		}
		if _, err := s.Use(t.Context(), recipient, sh.ID); (err != nil) != tc.ok {
			t.Errorf("%s admin=%v: use afterwards %v", tc.p.Username, tc.admin, err)
		}
	}
	if log := strings.Join(f.events, "\n"); !strings.Contains(log, "HOST_SHARED") || !strings.Contains(log, "HOST_SHARE_ENDED") {
		t.Errorf("audit:\n%s", log)
	}
}

func TestHTTP(t *testing.T) {
	s, f := setup()
	steps := &principaltest.StepUp{}
	limited := false
	mux := http.NewServeMux()
	(&HTTP{Service: s, StepUp: steps, Admin: true, Logger: slog.New(slog.DiscardHandler),
		Limited: func(*http.Request, int64) bool { return limited }}).Register(mux)
	do := func(p principal.Principal, method, path, body, grant string) (int, string) {
		t.Helper()
		r := httptest.NewRequestWithContext(principal.With(t.Context(), p), method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(StepUpHeader, grant)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	p, body := principaltest.User(owner), `{"host_id":"h1","username":"rene","days":0}`
	if code, out := do(p, "POST", "/api/host-shares", body, ""); code != http.StatusForbidden || !strings.Contains(out, "step_up_required") {
		t.Fatalf("without confirmation: %d %s", code, out)
	}
	steps.Issue(p, principal.ActionHostShare, GiveTarget("h1", "sam"), "g1")
	if code, _ := do(p, "POST", "/api/host-shares", body, "g1"); code != http.StatusForbidden {
		t.Fatalf("a confirmation for another recipient: %d", code)
	}
	steps.Issue(p, principal.ActionHostShare, GiveTarget("h1", "rene"), "g2")
	calls := len(steps.Calls())
	if code, _ := do(p, "POST", "/api/host-shares", `{"host_id":"h1","username":"nobody","days":0}`, "g2"); code != http.StatusBadRequest || len(steps.Calls()) != calls {
		t.Fatalf("a refused recipient spent the confirmation: %d", code)
	}
	if code, out := do(p, "POST", "/api/host-shares", body, "g2"); code != http.StatusOK {
		t.Fatalf("share: %d %s", code, out)
	}
	for _, bad := range []string{`{"host_id":"h1","username":"rene","days":1.5}`, `{"host_id":"h1","level":"root"}`, `[]`} {
		if code, _ := do(p, "POST", "/api/host-shares", bad, ""); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, code)
		}
	}
	limited = true
	if code, _ := do(p, "POST", "/api/host-shares", body, ""); code != http.StatusTooManyRequests {
		t.Errorf("over the limit: %d", code)
	}

	var got struct {
		Enabled         bool
		Given, Received []Share
	}
	list := func(user int64) string {
		t.Helper()
		code, out := do(principaltest.User(user), "GET", "/api/host-shares", "", "")
		got.Given, got.Received = nil, nil
		if err := json.Unmarshal([]byte(out), &got, json.MatchCaseInsensitiveNames(true)); code != http.StatusOK || err != nil {
			t.Fatalf("list: %d %s %v", code, out, err)
		}
		return out
	}
	if out := list(recipient); len(got.Received) != 1 || len(got.Given) != 0 || strings.Contains(out, "h1") || strings.Contains(out, "t1") {
		t.Errorf("the recipient reads %s", out)
	}
	id := got.Received[0].ID
	if out := list(stranger); len(got.Received)+len(got.Given) != 0 {
		t.Errorf("a stranger reads %s", out)
	}
	f.on = false
	if list(recipient); got.Enabled || len(got.Received) != 0 {
		t.Errorf("switched off the recipient reads %+v", got)
	}
	if list(owner); len(got.Given) != 1 {
		t.Errorf("switched off the owner reads %+v", got)
	}

	for _, method := range []string{"GET /admin/api/host-shares", "DELETE /admin/api/host-shares/" + id} {
		verb, path, _ := strings.Cut(method, " ")
		if code, _ := do(principaltest.User(stranger), verb, path, "", ""); code != http.StatusNotFound {
			t.Errorf("%s without the right: %d", method, code)
		}
	}
	if code, out := do(principaltest.Admin(stranger), "GET", "/admin/api/host-shares", "", ""); code != http.StatusOK || !strings.Contains(out, id) {
		t.Errorf("administrator: %d %s", code, out)
	}
	if code, _ := do(principaltest.Admin(stranger), "DELETE", "/admin/api/host-shares/"+id, "", ""); code != http.StatusOK {
		t.Errorf("administrator ends the share: %d", code)
	}
}
