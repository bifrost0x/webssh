package httpapi

import (
	"fmt"
	"net/http"
)

// area is one part of the route catalog. Each area has its own file
// routes_<name>.go.
type area struct {
	name  string
	built []route
}

// areas are the parts of the catalog after the core routes, in a fixed order.
var areas = []area{
	{"ldap", ldapBuilt},
	{"oidc", oidcBuilt},
	{"github", githubBuilt},
	{"accounts", accountsBuilt},
	{"backup", backupBuilt},
	{"operations", operationsBuilt},
	{"hostcontext", hostcontextBuilt},
	{"sharing", sharingBuilt},
	{"discovery", discoveryBuilt},
	{"serverops", serveropsBuilt},
	{"credentials", credentialsBuilt},
	{"automation", automationBuilt},
	{"schedules", schedulesBuilt},
	{"transfers", transfersBuilt},
	{"files", filesBuilt},
}

// catalogRoutes are the routes with an access level: the core routes and every built
// area route.
func catalogRoutes() []route {
	out := append([]route(nil), coreRoutes...)
	for _, a := range areas {
		out = append(out, a.built...)
	}
	return out
}

// droppedRoutes are routes of the Python release that this server does
// not have, each with its reason. They answer 404 like any unknown
// route; the migration notice lists them. Together with catalogRoutes
// they cover every route of the Python release;
// TestRouteCatalogCoversPython checks that against the Flask url_map in
// testdata/python-routes.json.
var droppedRoutes = map[string]string{
	"POST /api/automation/vault/apply":   vaultReplaced,
	"POST /api/automation/vault/intents": vaultReplaced,
	"POST /api/automation/vault/lock":    vaultReplaced,
	"POST /api/credentials/apply":        vaultReplaced,
	"POST /api/credentials/lock":         vaultReplaced,
	"POST /api/totp/disable":             "no caller: TOTP is turned off through the one MFA switch of the settings page",
}

// vaultReplaced is the reason of the passphrase vault routes.
const vaultReplaced = "no caller since 3.0: the passphrase vault was replaced by saved passwords; the import of an old vault stays"

// DisableArea answers every route of the named area that has no handler
// with 404, for an area the configuration turns off: the OIDC routes
// without OIDC_ENABLED, which the Python release answers with 404 too.
// Routes the area shares with another area keep their handler. It must
// be called before Finish.
func (h *Handler) DisableArea(name string) error {
	for _, a := range areas {
		if a.name != name {
			continue
		}
		for _, rt := range a.built {
			if !h.registered(rt.pattern) {
				h.mux.Handle(rt.pattern, http.HandlerFunc(h.unwired))
			}
		}
		return nil
	}
	return fmt.Errorf("httpapi: no route area %q", name)
}
