//go:build lab

package main

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/auth"
	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// lockLab is a writable copy of the lab directory: a container of the lab
// LDAP image of its own, so locking a user never writes to the shared lab.
// WEBSSH_LAB_LDAP_LOCK names the container, WEBSSH_LAB_LDAP_LOCK_URL its
// address and WEBSSH_LAB_LDAP_LOCK_DIR the directory with secrets/root
// (the rootdn password) and secrets/lena (the test user's password).
type lockLab struct {
	container, url, dir string
}

func openLockLab(t *testing.T) lockLab {
	t.Helper()
	l := lockLab{os.Getenv("WEBSSH_LAB_LDAP_LOCK"), os.Getenv("WEBSSH_LAB_LDAP_LOCK_URL"), os.Getenv("WEBSSH_LAB_LDAP_LOCK_DIR")}
	if l.container == "" || l.url == "" || l.dir == "" {
		t.Skip("set WEBSSH_LAB_LDAP_LOCK, WEBSSH_LAB_LDAP_LOCK_URL and WEBSSH_LAB_LDAP_LOCK_DIR to a writable lab directory")
	}
	return l
}

func (l lockLab) secret(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(l.dir, "secrets", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// modify applies an LDIF change as the rootdn inside the container. It
// also runs from a cleanup, after the test context ended.
func (l lockLab) modify(t *testing.T, ldif string) {
	t.Helper()
	// #nosec G204 -- test-only: the container name comes from the test environment.
	cmd := exec.CommandContext(context.Background(), "docker", "--context", "rootless", "exec", "-i", "-e", "LDAPTLS_CACERT=/etc/openldap/tls/ca.crt",
		l.container, "ldapmodify", "-ZZ", "-x", "-H", "ldap://127.0.0.1", "-D", "cn=admin,dc=lab,dc=test", "-w", l.secret(t, "root"))
	cmd.Stdin = strings.NewReader(ldif)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ldapmodify: %v %s", err, out)
	}
}

const lenaDN = "uid=lena,ou=people,dc=lab,dc=test"

// TestLabLDAPLockEndsPasskeySignIn locks a directory user who signed in
// once with the directory password. The next sign-in without the
// directory password (the passkey path of the flow) is refused at once,
// although the last directory check is fresh, and the open session ends.
func TestLabLDAPLockEndsPasskeySignIn(t *testing.T) {
	l := openLockLab(t)
	env, _ := labLDAPEnv(t)
	env["LDAP_URL"] = l.url
	env["LDAP_PROVIDER_ID"] = "locklab"
	env["LDAP_USER_FILTER"] = "(&(objectClass=inetOrgPerson)(uid={username})(!(description=locked)))"
	sys, ts := openTestSystem(t, env)
	signUp(t, ts.URL, "admin1", "first-password-1")

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, body := get(t, c, ts.URL+"/login")
	form := url.Values{"username": {"lena"}, "password": {l.secret(t, "lena")}, "csrf_token": {csrfField.FindStringSubmatch(body)[1]}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/login/ldap", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", ts.URL)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("directory sign-in: %d", resp.StatusCode)
	}
	var id int64
	if err := sys.db.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT id FROM accounts_users WHERE username = 'lena'`).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	passkey := func() (*httptest.ResponseRecorder, error) {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/webauthn/auth/verify", nil)
		return w, sys.flow.SignInDirect(w, r, id, "passkey", auth.AssurancePhishingResistant, nil)
	}
	if _, err := passkey(); err != nil {
		t.Fatalf("passkey sign-in before the lock: %v", err)
	}

	l.modify(t, "dn: "+lenaDN+"\nchangetype: modify\nadd: description\ndescription: locked\n")
	t.Cleanup(func() {
		l.modify(t, "dn: "+lenaDN+"\nchangetype: modify\ndelete: description\n")
	})
	w, err := passkey()
	if !fault.Is(err, fault.AuthenticationNeeded) || len(w.Result().Cookies()) != 0 {
		t.Fatalf("passkey sign-in after the lock: %v", err)
	}
	if resp, _ := get(t, c, ts.URL+"/api/realtime/status"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session of the locked user: %d", resp.StatusCode)
	}
}
