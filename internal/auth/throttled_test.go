package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// requireThrottled checks that a refused sign-in form answers 429 with a
// whole number of seconds in Retry-After, so proxies and fail2ban can tell
// throttling apart from a wrong password.
func requireThrottled(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status %d, want 429", rec.Code)
	}
	seconds, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || seconds < 1 {
		t.Fatalf("Retry-After %q", rec.Header().Get("Retry-After"))
	}
}

func TestSetRetryAfterRoundsUp(t *testing.T) {
	t.Parallel()
	for after, want := range map[time.Duration]string{0: "1", -time.Second: "1", time.Millisecond: "1", time.Second: "1", 1500 * time.Millisecond: "2", time.Minute: "60"} {
		rec := httptest.NewRecorder()
		setRetryAfter(rec, after)
		if got := rec.Header().Get("Retry-After"); got != want {
			t.Errorf("%v: got %q, want %q", after, got, want)
		}
	}
}

func TestRegistrationLimitAnswers429(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	e.flow.Limits.Default = Rule{Limit: 2, Window: time.Minute}
	b := e.browser()
	mismatch := url.Values{"username": {"bob"}, "password": {"fixture-pw1"}, "confirm_password": {"other"}}
	for range 2 {
		if rec := b.do("POST", "/register", mismatch); rec.Code != http.StatusOK {
			t.Fatalf("before the limit: %d", rec.Code)
		}
	}
	rec := b.do("POST", "/register", mismatch)
	if got := e.pages.last(); got.page != "register" || got.form.Flashes[0].Message != "Too many registration attempts. Please try again later." {
		t.Fatalf("registration limit: %+v", got)
	}
	requireThrottled(t, rec)
}
