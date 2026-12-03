package local

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/accounts"
)

// Account is what a grant is checked against: the account as the store
// has it when the source is opened, never the name the session carries.
type Account struct {
	Name    string
	Managed accounts.Manager
	Admin   bool
}

// grantee is one entry of "users": an account name and the sign-in that
// manages it. "alice" is the local account alice, "ldap:alice" the
// account an LDAP directory provisioned, "github:alice" the one GitHub
// sign-in provisioned. A local name cannot be taken by an LDAP or GitHub
// account of the same name, and the other way round.
type grantee struct {
	managed accounts.Manager
	folded  string
}

// Grants are the accounts and roles a source is shared with.
type Grants struct {
	users []grantee
	roles []string
}

func parseGrants(users, roles []string) (Grants, error) {
	var g Grants
	if len(users)+len(roles) == 0 {
		return g, errors.New(`"users" and "roles" are empty: the source would be shared with nobody`)
	}
	if len(users)+len(roles) > maxGrants {
		return g, fmt.Errorf("more than %d users and roles", maxGrants)
	}
	for _, raw := range users {
		u, err := parseGrantee(raw)
		if err != nil {
			return g, err
		}
		if !slices.Contains(g.users, u) {
			g.users = append(g.users, u)
		}
	}
	for _, r := range roles {
		if r != RoleAdmin && r != RoleUser {
			return g, fmt.Errorf(`role %q is unknown; use %q or %q`, r, RoleAdmin, RoleUser)
		}
		if !slices.Contains(g.roles, r) {
			g.roles = append(g.roles, r)
		}
	}
	return g, nil
}

func parseGrantee(raw string) (grantee, error) {
	managed, name := accounts.ManagedLocal, raw
	if prefix, rest, ok := strings.Cut(raw, ":"); ok {
		switch prefix {
		case "ldap":
			managed = accounts.ManagedLDAP
		case "github":
			managed = accounts.ManagedGitHub
		default:
			return grantee{}, fmt.Errorf(`user %q: the prefix must be "ldap:" or "github:"`, raw)
		}
		name = rest
	}
	if name == "" || len(name) > maxGrantBytes || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsSpace) ||
		strings.ContainsFunc(name, unicode.IsControl) {
		return grantee{}, errors.New(`every entry of "users" must be an account name`)
	}
	return grantee{managed: managed, folded: accounts.FoldName(name)}, nil
}

// Allows reports whether the account may use the source.
func (g Grants) Allows(a Account) bool {
	if a.Name == "" {
		return false
	}
	if slices.Contains(g.roles, RoleUser) || a.Admin && slices.Contains(g.roles, RoleAdmin) {
		return true
	}
	return slices.Contains(g.users, grantee{managed: a.Managed, folded: accounts.FoldName(a.Name)})
}

// reservesLocal reports whether a local account of this name is named in
// the grants.
func (g Grants) reservesLocal(name string) bool {
	return slices.Contains(g.users, grantee{managed: accounts.ManagedLocal, folded: accounts.FoldName(name)})
}

// Reserves reports whether any definition shares a source with the local
// account name. Such a name cannot be registered by a visitor: only an
// administrator may create it, as for names in ADMIN_USERS. Otherwise
// the first person to register the name would get the files.
func Reserves(defs []Definition, name string) bool {
	return slices.ContainsFunc(defs, func(d Definition) bool { return d.Grants.reservesLocal(name) })
}
