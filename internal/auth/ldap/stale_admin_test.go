package ldap

import (
	"net/http"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
)

// The route admitted administrator 1; a demotion or lock that committed
// since then must stop the conversion inside its transaction.
func TestStaleAdministratorCannotConvert(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(a *Account){
		"demoted": func(a *Account) { a.IsAdmin = false },
		"locked":  func(a *Account) { a.IsLocked = true },
	} {
		t.Run(name+" link", func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.accounts.add(Account{ID: 5, Username: "erin"})
			f.dir.add("erin.dir", "uuid-e", "pw")
			change(f.accounts.accounts[1])
			f.stepup.Issue(admin, principal.ActionLDAPLink, "5", "g1")
			w := f.serve(t, "POST", "/admin/api/users/5/ldap-link", `{"confirm_username":"erin","directory_username":"erin.dir"}`, "g1")
			if w.Code != http.StatusForbidden {
				t.Fatalf("status %d %s", w.Code, w.Body)
			}
			if _, found, _ := f.svc.IdentityOf(t.Context(), 5); found || f.accounts.get(5).Managed != "" {
				t.Fatal("the account was converted")
			}
		})
		t.Run(name+" unlink", func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.linkUser(t, 7, "alice", "uuid-a", "pw-a")
			change(f.accounts.accounts[1])
			f.stepup.Issue(admin, principal.ActionLDAPUnlink, "7:1", "g")
			w := f.serve(t, "DELETE", "/admin/api/users/7/ldap-identities/1", `{"confirm_username":"alice","new_password":"long enough"}`, "g")
			if w.Code != http.StatusForbidden {
				t.Fatalf("status %d %s", w.Code, w.Body)
			}
			if _, found, _ := f.svc.IdentityOf(t.Context(), 7); !found || f.accounts.released[7] != "" {
				t.Fatal("the identity was unlinked")
			}
		})
	}
}
