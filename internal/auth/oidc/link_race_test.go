package oidc

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/store"
)

// A lock that commits between the account check of the callback and the
// link must refuse the link.
func TestSelfLinkRefusesAccountLockedDuringLink(t *testing.T) {
	t.Parallel()
	x := newHarness(t, nil)
	alice := principaltest.User(1)
	x.stepUp.Issue(alice, principal.ActionOIDCSelfLink, "1", "g1")
	cb := x.redirect(t, authURLOf(t, x.do(t, "POST", "/api/account/oidc/link/start", "b", alice, "", auth.StepUpHeader, "g1")))
	x.accounts.mu.Lock()
	x.accounts.onTx = func(a *fakeAccounts) {
		acc, _ := a.OIDCAccount(t.Context(), 1)
		acc.Locked = true
		a.set(acc)
	}
	x.accounts.mu.Unlock()
	if w := x.do(t, "GET", cb, "b", alice, ""); !strings.Contains(w.Body.String(), msgLinkFailed) {
		t.Fatalf("link of an account locked meanwhile: %d %s", w.Code, w.Body)
	}
	if _, err := x.h.Links.Account(t.Context(), auth.Identity{Issuer: x.f.srv.URL, Subject: "subject-1"}); err == nil {
		t.Fatal("identity linked to an account locked during the link")
	}
}

// An identity unlinked between its match and the session ends the sign-in.
func TestSignInRefusesIdentityUnlinkedMeanwhile(t *testing.T) {
	t.Parallel()
	x := newHarness(t, nil)
	linked := x.link(t, 1, "subject-1")
	x.signIn.during = func() {
		if err := x.h.Links.DB.Write(t.Context(), func(tx *store.Tx) error {
			return x.h.Links.UnlinkTx(t.Context(), tx, 1, linked)
		}); err != nil {
			t.Error(err)
		}
	}
	cb := x.redirect(t, authURLOf(t, x.do(t, "GET", "/oidc/login", "b1", principal.Principal{}, "")))
	if w := x.do(t, "GET", cb, "b1", principal.Principal{}, ""); !strings.Contains(w.Body.String(), msgNotLinked) || x.signIn.last != nil {
		t.Fatalf("callback: %d %s", w.Code, w.Body)
	}
}
