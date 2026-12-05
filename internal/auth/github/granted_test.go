package github

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A name a configuration grants rights to (TAILSCALE_SSH_ALLOWED_WEBSSH_USERS)
// is created by GitHub sign-in only while it is limited to organizations;
// otherwise whoever owns the GitHub login would get the rights. The refused
// sign-in fails with the provisioning error and the log names the setting.
func TestGrantedNamesNeedOrganizations(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name     string
		settings map[string]any
		created  bool
	}{
		{"no organizations", map[string]any{"auto_provision": true}, false},
		{"limited to organizations", map[string]any{"auto_provision": true, "allowed_orgs": "lab-org"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			logs := &lockedLog{}
			e.svc.Logger = slog.New(slog.NewTextHandler(logs, nil))
			e.svc.Granted = func(name string) (string, bool) {
				return "TAILSCALE_SSH_ALLOWED_WEBSSH_USERS", strings.EqualFold(name, "Octo_Alice")
			}
			e.configure(c.settings)
			cb := e.authorize(e.do("GET", "/auth/github/login", "b1", none, nil, ""), "octo-alice")
			rec := e.do("GET", cb, "b1", none, nil, "")
			if rec.Code != http.StatusFound {
				t.Fatalf("callback: %d %s", rec.Code, rec.Body)
			}
			created := len(e.accounts.accounts) == 1
			if created != c.created {
				t.Fatalf("account created = %v, want %v (%s)", created, c.created, rec.Body)
			}
			warned := strings.Contains(logs.String(), "set allowed_orgs")
			if c.created {
				if acc := e.accounts.get(e.signIn.signed[0]); acc.Username != "octo_alice" || acc.Managed != "github" || warned {
					t.Fatalf("provisioned %+v, warned %v", acc, warned)
				}
				return
			}
			if !strings.Contains(rec.Body.String(), msgProvision) || len(e.signIn.signed) != 0 || !warned ||
				strings.Count(logs.String(), "level=WARN") != 1 || !strings.Contains(logs.String(), "user=octo_alice") {
				t.Fatalf("refusal: %s\nlog:\n%s", rec.Body, logs.String())
			}
		})
	}
	// A name the list does not hold is provisioned without organizations.
	e := newEnv(t)
	e.svc.Granted = func(string) (string, bool) { return "", false }
	e.configure(map[string]any{"auto_provision": true})
	cb := e.authorize(e.do("GET", "/auth/github/login", "b1", none, nil, ""), "octo-alice")
	if rec := e.do("GET", cb, "b1", none, nil, ""); rec.Code != http.StatusFound || len(e.accounts.accounts) != 1 {
		t.Fatalf("unlisted name: %d %s", rec.Code, rec.Body)
	}
}

// A listed name that already has an account is not created again, so the
// sign-in goes on to the next candidate as with organizations set: that
// name is not listed and gets no rights.
func TestGrantedNameThatExistsTakesTheNextCandidate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	logs := &lockedLog{}
	e.svc.Logger = slog.New(slog.NewTextHandler(logs, nil))
	e.svc.Granted = func(name string) (string, bool) {
		return "TAILSCALE_SSH_ALLOWED_WEBSSH_USERS", strings.EqualFold(name, "Octo_Alice")
	}
	e.accounts.add("octo_alice", "")
	e.configure(map[string]any{"auto_provision": true})
	cb := e.authorize(e.do("GET", "/auth/github/login", "b1", none, nil, ""), "octo-alice")
	rec := e.do("GET", cb, "b1", none, nil, "")
	if rec.Code != http.StatusFound || len(e.signIn.signed) != 1 {
		t.Fatalf("callback: %d %s\nlog:\n%s", rec.Code, rec.Body, logs.String())
	}
	acc := e.accounts.get(e.signIn.signed[0])
	if strings.EqualFold(acc.Username, "octo_alice") || acc.Managed != "github" || strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("provisioned %+v\nlog:\n%s", acc, logs.String())
	}
}
