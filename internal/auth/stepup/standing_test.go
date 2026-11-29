package stepup

import (
	"context"
	"testing"

	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

// refusing is a Standing that refuses the accounts in it.
type refusing map[int64]error

func (r refusing) check(_ context.Context, userID int64) error { return r[userID] }

// TestGrantsAskStanding: a grant proven without the directory password
// (recent strong sign-in, passkey, a provider) needs the provider to
// confirm the account at once.
func TestGrantsAskStanding(t *testing.T) {
	t.Parallel()
	signedOut := fault.New(fault.AuthenticationNeeded, "")
	t.Run("recent strong sign-in", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		p := principaltest.User(8)
		refused := refusing{8: signedOut}
		e.svc.Standing = refused.check
		e.sessions.byID[p.SessionID] = SessionAssurance{Level: auth.AssurancePhishingResistant, StrongAt: e.clock.Now(), Methods: []string{"passkey"}}
		if c, err := e.svc.Begin(t.Context(), p, principal.ActionKeyReplace, "k", ChannelAccount); !fault.Is(err, fault.AuthenticationNeeded) || c.Grant != "" {
			t.Fatalf("refused account: %+v %v", c, err)
		}
		delete(refused, 8)
		if c, err := e.svc.Begin(t.Context(), p, principal.ActionKeyReplace, "k", ChannelAccount); err != nil || c.Grant == "" {
			t.Fatalf("eligible account: %+v %v", c, err)
		}
	})
	t.Run("passkey proof", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		p := principaltest.User(9)
		refused := refusing{9: signedOut}
		e.svc.Standing = refused.check
		e.passkeys.enrolled[9] = true
		e.sessions.byID[p.SessionID] = SessionAssurance{Level: auth.AssuranceBasic, Methods: []string{"ldap"}}
		c, err := e.svc.Begin(t.Context(), p, principal.ActionKeyReplace, "k", ChannelAccount)
		if err != nil || c.Intent == "" {
			t.Fatalf("begin: %+v %v", c, err)
		}
		if _, err := e.svc.PasskeyOptions(t.Context(), p, c.Intent); err != nil {
			t.Fatal(err)
		}
		if g, err := e.svc.Prove(t.Context(), p, c.Intent, Proof{Method: MethodPasskey, Credential: []byte(`{"id":"good"}`)}); !fault.Is(err, fault.AuthenticationNeeded) || g != "" {
			t.Fatalf("refused account: %q %v", g, err)
		}
	})
	t.Run("provider proof", func(t *testing.T) {
		t.Parallel()
		e, p := oidcEnv(t)
		refused := refusing{p.UserID: fault.New(fault.Unavailable, "Directory sign-in is temporarily unavailable")}
		e.svc.Standing = refused.check
		c, err := e.svc.Begin(t.Context(), p, principal.ActionKeyReplace, "k", ChannelAccount)
		if err != nil {
			t.Fatal(err)
		}
		if g, err := e.svc.ProveExternal(t.Context(), p, c.Intent, "oidc", auth.AssuranceBasic); !fault.Is(err, fault.Unavailable) || g != "" {
			t.Fatalf("directory without verdict: %q %v", g, err)
		}
	})
}
