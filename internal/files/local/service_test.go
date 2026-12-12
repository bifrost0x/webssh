package local

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
)

type fakeAccounts map[int64]accounts.Account

func (f fakeAccounts) Get(_ context.Context, id int64) (accounts.Account, error) {
	if a, ok := f[id]; ok {
		return a, nil
	}
	return accounts.Account{}, errors.New("no account")
}

type fakeAudit struct {
	mu     sync.Mutex
	events []string
}

func (a *fakeAudit) Security(event string, kv ...any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	line := event
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] == "reason" || kv[i] == "source" {
			line += " " + kv[i].(string) + "=" + kv[i+1].(string)
		}
	}
	a.events = append(a.events, line)
}

type fakeQuotas struct {
	mu   sync.Mutex
	held map[int64]int
}

func (q *fakeQuotas) Reserve(_ context.Context, kind string, user int64, n int64) (func(), error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if kind != "quick_connection" || q.held[user] >= 1 {
		return nil, fault.New(fault.SMBQuotaExceeded, "")
	}
	q.held[user]++
	return func() { q.mu.Lock(); q.held[user]--; q.mu.Unlock() }, nil
}

func newService(t *testing.T) (*Service, *files.Registry, *fakeAudit, *fakeQuotas, *fixture) {
	t.Helper()
	f := newFixture(t, false)
	defs, err := Parse([]byte(`{"sources": [{"id": "share", "path": "` + f.root + `", "mode": "read-write", "users": ["alice"]},
		{"id": "admins", "path": "` + f.root + `", "roles": ["admin"]}]}`))
	must(t, err)
	q := &fakeQuotas{held: map[int64]int{}}
	reg := files.NewRegistry(files.RegistryOptions{Quotas: q})
	t.Cleanup(reg.Shutdown)
	audit := &fakeAudit{}
	svc := NewService(defs, f.protected())
	svc.Accounts = fakeAccounts{
		1: {ID: 1, Username: "alice"},
		2: {ID: 2, Username: "bob", IsAdmin: true},
		3: {ID: 3, Username: "alice2", IsLocked: true},
		4: {ID: 4, Username: "Alice", Managed: accounts.ManagedLDAP},
	}
	svc.Registry, svc.Audit = reg, audit
	svc.Register()
	return svc, reg, audit, q, f
}

func who(id int64) principal.Principal {
	return principal.Principal{UserID: id, SessionID: "s" + string(rune('0'+id)), Username: "u"}
}

func TestServiceGrantsAreEnforcedOnOpen(t *testing.T) {
	svc, reg, audit, q, _ := newService(t)
	ctx := context.Background()
	b, release, err := reg.Resolve(ctx, who(1), "local:share", files.CapWrite)
	must(t, err)
	release()
	if _, ok := b.(*Backend); !ok {
		t.Fatalf("backend %T", b)
	}
	d, caps, err := reg.Describe(who(1), "local:share")
	must(t, err)
	pub := files.PublicSource(d, caps)
	if pub.Kind != "local" || pub.Label != "Local: share" || pub.Endpoint != "" || !slices.Contains(pub.Capabilities, "write") {
		t.Fatalf("descriptor %+v", pub)
	}
	if q.held[1] != 1 {
		t.Fatal("no quota held for the open source")
	}
	// Not shared, unknown and locked answer the same.
	_, _, errBob := reg.Resolve(ctx, who(2), "local:share", files.CapList)
	_, _, errUnknown := reg.Resolve(ctx, who(2), "local:nope", files.CapList)
	_, _, errLocked := reg.Resolve(ctx, who(3), "local:share", files.CapList)
	_, _, errLDAP := reg.Resolve(ctx, who(4), "local:share", files.CapList)
	for _, err := range []error{errBob, errUnknown, errLocked, errLDAP} {
		wantCode(t, err, fault.SourceUnavailable)
		if fe, _ := fault.From(err); fe.Message != "" {
			t.Fatalf("refusal tells more than an unknown source: %q", fe.Message)
		}
	}
	// A recovery session is never granted.
	rec := who(1)
	rec.SessionID, rec.Recovery = "rec", true
	_, _, err = reg.Resolve(ctx, rec, "local:share", files.CapList)
	wantCode(t, err, fault.SourceUnavailable)
	// Roles.
	_, release, err = reg.Resolve(ctx, who(2), "local:admins", files.CapList)
	must(t, err)
	release()
	// Read-only is enforced on the capability as well.
	_, _, err = reg.Resolve(ctx, who(2), "local:admins", files.CapWrite)
	wantCode(t, err, fault.SourceUnavailable)
	audit.mu.Lock()
	defer audit.mu.Unlock()
	for _, want := range []string{"LOCAL_SOURCE_OPENED source=share", "LOCAL_SOURCE_REFUSED source=share reason=not_shared"} {
		if !slices.Contains(audit.events, want) {
			t.Errorf("audit %q missing in %v", want, audit.events)
		}
	}
	// Close frees the quota.
	must(t, reg.Close(who(1), "local:share"))
	if q.held[1] != 0 {
		t.Fatal("quota not freed")
	}
	_ = svc
}

func TestServiceAvailable(t *testing.T) {
	svc, _, _, _, _ := newService(t)
	ctx := context.Background()
	ids := func(p principal.Principal) []string {
		var out []string
		for _, l := range svc.Available(ctx, p) {
			out = append(out, l.SourceID)
		}
		return out
	}
	if got := ids(who(1)); !slices.Equal(got, []string{"local:share"}) {
		t.Fatalf("alice: %v", got)
	}
	if got := ids(who(2)); !slices.Equal(got, []string{"local:admins"}) {
		t.Fatalf("bob: %v", got)
	}
	if got := ids(who(3)); len(got) != 0 {
		t.Fatalf("locked: %v", got)
	}
}

func TestServiceRefusesMissingMarker(t *testing.T) {
	_, reg, audit, q, f := newService(t)
	must(t, removeMarker(f))
	_, _, err := reg.Resolve(context.Background(), who(1), "local:share", files.CapList)
	wantCode(t, err, fault.SourceUnavailable)
	if q.held[1] != 0 {
		t.Fatal("quota held after a refused open")
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	if !slices.Contains(audit.events, "LOCAL_SOURCE_REFUSED source=share reason=marker_missing") {
		t.Fatalf("audit %v", audit.events)
	}
}

// The administration page gets the states of all sources within a time
// below the write deadline of the HTTP edge, however many sources hang
// and however long their operation timeout is: probes run side by side,
// and one that has not finished in time shows as not responding.
func TestStatusesAreBounded(t *testing.T) {
	saved := statusBudget
	statusBudget = 200 * time.Millisecond
	defer func() { statusBudget = saved }()
	f := newFixture(t, true)
	var defs []Definition
	for _, id := range []string{"a", "b", "c"} {
		defs = append(defs, Definition{ID: id, Path: f.root, Marker: DefaultMarker, MaxOperations: 1, OperationTimeout: time.Hour})
	}
	svc := NewService(defs, f.protected())
	hang := make(chan struct{})
	defer close(hang)
	for _, src := range svc.sources {
		go func() { _ = do(context.Background(), src.lim, func() error { <-hang; return nil }) }()
	}
	time.Sleep(50 * time.Millisecond) // the hanging calls hold every slot
	begin := time.Now()
	out := svc.Statuses(context.Background())
	if took := time.Since(begin); took > 2*time.Second {
		t.Fatalf("statuses took %v", took)
	}
	for _, st := range out {
		if st.State != StateNotResponding {
			t.Errorf("%s: %s", st.ID, st.State)
		}
	}
}

// With the admin switch sftp_chmod_enabled off, a read-write source
// offers no permission changes and refuses them on the server, as an
// SFTP source does.
func TestChmodFollowsTheAdminSwitch(t *testing.T) {
	svc, reg, _, _, f := newService(t)
	svc.Chmod = func(context.Context) bool { return false }
	ctx := context.Background()
	writeFile(t, f.root+"/f", "x")
	b, release, err := reg.Resolve(ctx, who(1), "local:share", files.CapWrite)
	must(t, err)
	defer release()
	if b.Capabilities().Ops.Has(files.CapChmod) {
		t.Fatal("chmod offered with the switch off")
	}
	wantCode(t, b.(*Backend).Chmod(ctx, "/f", 0o600), fault.UnsupportedOperation)
	if _, _, err := reg.Resolve(ctx, who(1), "local:share", files.CapChmod); err == nil {
		t.Fatal("resolved for chmod with the switch off")
	}
}

// With ChmodSwitch, the switch applies to a source that is already open.
func TestChmodSwitchAppliesToAnOpenSource(t *testing.T) {
	svc, reg, _, _, f := newService(t)
	var on atomic.Bool
	svc.ChmodSwitch = on.Load
	ctx := context.Background()
	writeFile(t, f.root+"/f", "x")
	b, release, err := reg.Resolve(ctx, who(1), "local:share", files.CapWrite)
	must(t, err)
	defer release()
	if c := b.Capabilities(); c.Ops.Has(files.CapChmod) || !c.ChmodOff {
		t.Fatalf("switch off: %+v", c)
	}
	wantCode(t, b.(*Backend).Chmod(ctx, "/f", 0o600), fault.UnsupportedOperation)
	on.Store(true)
	if c := b.Capabilities(); !c.Ops.Has(files.CapChmod) || c.ChmodOff {
		t.Fatalf("switch on: %+v", c)
	}
	must(t, b.(*Backend).Chmod(ctx, "/f", 0o600))
}
