package webauthn

import (
	"bytes"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// Many sign-in requests from one address remove neither the sign-in of a
// browser elsewhere nor the challenge of an account, and leave no rows.
func TestManySignInsFromOneAddressKeepOthers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.svc.challenges()
	ctx := t.Context()
	if _, err := c.issue(ctx, purposeStepUp, 1, "account-step-up-01"); err != nil {
		t.Fatal(err)
	}
	want, err := e.svc.issueSignIn("other-browser-0001", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxChallenges + 5 {
		if _, err := e.svc.issueSignIn("many-browsers-00-"+strconv.Itoa(i), "198.51.100.7"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := e.svc.consumeSignIn("other-browser-0001"); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("sign-in from another address removed: %v", err)
	}
	if _, err := c.consume(ctx, purposeStepUp, 1, "account-step-up-01"); err != nil {
		t.Fatalf("account challenge removed by sign-ins: %v", err)
	}
	var n int
	_ = e.svc.DB.Read(ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM webauthn_challenges`).Scan(&n)
	})
	if n != 0 {
		t.Fatalf("%d challenges stored for sign-ins", n)
	}
}

// A sign-in challenge is replaced by the next one of the browser, answers
// once and expires.
func TestSignInChallenge(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	first, _ := e.svc.issueSignIn("login-binding-0001", "")
	second, _ := e.svc.issueSignIn("login-binding-0001", "")
	if bytes.Equal(first, second) || len(second) != challengeBytes {
		t.Fatal("challenge not fresh")
	}
	if got, err := e.svc.consumeSignIn("login-binding-0001"); err != nil || !bytes.Equal(got, second) {
		t.Fatalf("consume: %v", err)
	}
	if _, err := e.svc.consumeSignIn("login-binding-0001"); !errors.Is(err, errChallenge) {
		t.Fatalf("second answer: %v", err)
	}
	_, _ = e.svc.issueSignIn("login-binding-0001", "")
	e.clock.Advance(ChallengeTTL + time.Second)
	if _, err := e.svc.consumeSignIn("login-binding-0001"); !errors.Is(err, errChallenge) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := e.svc.issueSignIn("short", ""); !fault.Is(err, fault.InvalidRequest) {
		t.Fatalf("short binding: %v", err)
	}
}

// One account cannot hold more than maxPerAccount challenges.
func TestAccountChallengesAreBounded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := e.svc.challenges()
	ctx := t.Context()
	for i := range maxPerAccount + 4 {
		if _, err := c.issue(ctx, purposeMFA, 2, "account-binding-"+strconv.Itoa(1000+i)); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	_ = e.svc.DB.Read(ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM webauthn_challenges WHERE user_id = 2`).Scan(&n)
	})
	if n != maxPerAccount {
		t.Fatalf("account holds %d challenges, want %d", n, maxPerAccount)
	}
	if _, err := c.consume(ctx, purposeMFA, 2, "account-binding-"+strconv.Itoa(1000+maxPerAccount+3)); err != nil {
		t.Fatalf("newest account challenge evicted: %v", err)
	}
}
