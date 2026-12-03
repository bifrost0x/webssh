package smb

import (
	"context"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
)

type fakePasswords struct {
	password string
	calls    int
	got      CredentialRequest
}

func (f *fakePasswords) ConnectionPassword(_ context.Context, _ principal.Principal, req CredentialRequest) ([]byte, error) {
	f.calls++
	f.got = req
	return []byte(f.password), nil
}

// busySources refuses every reservation, so a connect that gets past the
// saved password ends there without dialling.
type busySources struct{ calls int }

func (b *busySources) Reserve(context.Context, principal.Principal, files.SourceKind) (*files.Slot, error) {
	b.calls++
	return nil, fault.New(fault.Busy, "")
}

// A connect with a saved password checks the share fields before it asks
// for the password, and a valid target reaches the vault. The check must
// not refuse the target for the password it has not resolved yet.
func TestServiceConnectWithSavedPassword(t *testing.T) {
	p := principal.Principal{UserID: 7, SessionID: "s"}
	good := Target{Host: "nas.example", Share: "Data", Domain: "LAB", Username: "alice"}
	for name, c := range map[string]struct {
		edit      func(*Target)
		code      fault.Code
		resolving bool
	}{
		"saved share":    {func(*Target) {}, fault.SMBQuotaExceeded, true},
		"no domain":      {func(t *Target) { t.Domain = "" }, fault.SMBQuotaExceeded, true},
		"invalid user":   {func(t *Target) { t.Username = `LAB\alice` }, fault.InvalidRequest, false},
		"empty user":     {func(t *Target) { t.Username = "" }, fault.InvalidRequest, false},
		"invalid domain": {func(t *Target) { t.Domain = "a@b" }, fault.InvalidRequest, false},
		"invalid share":  {func(t *Target) { t.Share = "ADMIN$" }, fault.InvalidRequest, false},
	} {
		t.Run(name, func(t *testing.T) {
			pw, src := &fakePasswords{password: "saved-secret"}, &busySources{}
			s := &Service{Config: unitConfig(&countingNetwork{}, nil), Sources: src, Passwords: pw}
			tg := good
			c.edit(&tg)
			_, _, err := s.Connect(t.Context(), p, 1, ConnectRequest{RequestID: "r1", Target: tg, CredentialID: "smb:share-1"},
				func() bool { return true })
			wantCode(t, err, c.code)
			if resolved := pw.calls == 1; resolved != c.resolving {
				t.Fatalf("password resolved %d times", pw.calls)
			}
			if c.resolving && (pw.got.CredentialID != "smb:share-1" || pw.got.Target.Share != tg.Share || src.calls != 1) {
				t.Fatalf("unexpected credential request %+v, reservations %d", pw.got, src.calls)
			}
		})
	}
}

// A share connected with its saved password signs in to the lab: the
// request carries no password, only the credential.
func TestLabConnectWithSavedPassword(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			pw := &fakePasswords{password: tg.password}
			s := &Service{Config: labConfig(t, tg.port, nil), Sources: files.NewRegistry(files.RegistryOptions{}), Passwords: pw}
			target := tg.target()
			target.Password = nil
			d, _, err := s.Connect(t.Context(), principal.Principal{UserID: 1, SessionID: "s1"}, 1,
				ConnectRequest{RequestID: "r1", Target: target, CredentialID: "smb:lab"}, func() bool { return true })
			if err != nil {
				t.Fatalf("connect: %v (%+v)", err, DiagnosticOf(err))
			}
			if pw.calls != 1 || d.SourceID == "" {
				t.Fatalf("password resolved %d times, source %q", pw.calls, d.SourceID)
			}
		})
	}
}
