package hosts

import (
	"context"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pyjson"
	"github.com/bifrost0x/webssh/internal/pystr"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/tailscale"
	"github.com/bifrost0x/webssh/internal/store"
)

var errTailscaleConnect = fault.New(fault.NotAvailable, "Tailscale SSH is not available on this server.")

// Resolve returns the connection target of a saved host of owner, read
// from the stores at this moment (terminal.Profiles). Passwords never come
// from here: the target, a jump host with password sign-in and a SOCKS5
// proxy with a login get theirs from the request or the saved passwords;
// everything else is taken from the saved records, never from the
// browser. It fails with not_found
// for a host, jump host or proxy that does not exist for owner, and with
// not_available for routes the service is built without.
func (s *Service) Resolve(ctx context.Context, owner int64, profileID string) (client.Target, error) {
	var t client.Target
	err := s.DB.Read(ctx, func(tx *store.Tx) error {
		all, err := loadStores(ctx, tx, owner)
		if err != nil {
			return err
		}
		t, err = resolve(all, owner, profileID, s.Variants != nil)
		return err
	})
	if err != nil {
		return client.Target{}, classify(err, "Failed to load profiles")
	}
	return t, nil
}

func resolve(all stores, owner int64, profileID string, variants bool) (client.Target, error) {
	profiles := all["profiles"]
	index := find(profiles, profileID)
	if index < 0 {
		return client.Target{}, errProfileNotFound
	}
	p := &profiles[index]
	isTailscale := false
	switch p.text("auth_type") {
	case "tailscale":
		isTailscale = true
		if !variants {
			return client.Target{}, errTailscaleConnect
		}
	case "password", "key":
	default:
		return client.Target{}, invalid("Invalid auth_type")
	}
	if strings.Contains(p.text("username"), ":") && !variants {
		return client.Target{}, errGatewayUnavailable
	}
	hop, err := hopOf(p)
	if err != nil {
		return client.Target{}, err
	}
	if jump, _ := p.get("jump_host_id"); isTailscale && pyjson.Truthy(jump) {
		return client.Target{}, invalid(tailscale.ErrJumpHost.Message)
	}
	if socks, _ := p.get("socks_proxy_id"); isTailscale && pyjson.Truthy(socks) {
		return client.Target{}, invalid(tailscale.ErrSOCKS.Message)
	}
	mode, _ := startupMode(p.get)
	useTmux, _ := p.get("use_tmux")
	useHerdr, _ := p.get("use_herdr")
	herdr, _ := p.get("herdr")
	requirePQ, _ := p.get("require_post_quantum")
	t := client.Target{
		Owner:              owner,
		Hop:                hop,
		RequirePostQuantum: string(requirePQ) == "true",
		Display: client.Display{
			ProfileID:      profileID,
			Name:           p.text("name"),
			UseTmux:        string(useTmux) == "true",
			Herdr:          string(herdr) == "true",
			UseHerdr:       string(useHerdr) == "true",
			StartupCommand: string(mode) != `"none"`,
			Tailscale:      isTailscale,
		},
	}
	if id, _ := p.str("jump_host_id"); id != "" {
		jumps := all["jump_hosts"]
		j := find(jumps, id)
		if j < 0 {
			return client.Target{}, errJumpNotFound
		}
		jump, err := jumpHopOf(&jumps[j])
		if err != nil {
			return client.Target{}, err
		}
		t.Jumps = []client.Hop{jump}
		t.Display.JumpHostID = id
	}
	if id, _ := p.str("socks_proxy_id"); id != "" {
		proxies := all["socks_proxies"]
		j := find(proxies, id)
		if j < 0 {
			return client.Target{}, errSOCKSNotFound
		}
		proxy, err := socksOf(&proxies[j])
		if err != nil {
			return client.Target{}, err
		}
		t.Proxy = &proxy
		t.Display.SOCKSProxyID = id
	}
	return t, nil
}

// socksOf is a saved SOCKS5 proxy. A proxy with auth_type "password"
// carries its username; the password is added by the caller.
func socksOf(r *record) (client.SOCKS, error) {
	host, port, err := address(r)
	if err != nil {
		return client.SOCKS{}, err
	}
	remoteDNS, _ := r.get("remote_dns")
	proxy := client.SOCKS{Host: host, Port: port, RemoteDNS: string(remoteDNS) == "true"}
	if r.text("auth_type") == "password" {
		proxy.Username = r.text("username")
		if proxy.Username == "" {
			return client.SOCKS{}, refused("socks_username_required", "SOCKS5 proxy username required")
		}
	}
	return proxy, nil
}

// hopOf is one SSH hop of a saved host or jump host. The host is the
// stored name; host keys are kept under it. A hop with key sign-in names
// its key; any other hop signs in with a password the caller adds.
func hopOf(r *record) (client.Hop, error) {
	host, port, err := address(r)
	if err != nil {
		return client.Hop{}, err
	}
	legacy, _ := r.get("legacy_algorithms")
	hop := client.Hop{Host: host, Port: port, User: r.text("username"), Legacy: string(legacy) == "true"}
	if r.text("auth_type") == "key" {
		hop.Auth.KeyID = r.text("key_id")
		if hop.Auth.KeyID == "" {
			return client.Hop{}, refused("key_required", "key_id required for key authentication")
		}
	}
	return hop, nil
}

// jumpHopOf is the hop of a saved jump host. Like handle_ssh_connect it
// reads key_id whatever auth_type says, and a key wins over a password: a
// record with auth_type "password" and a key_id signs in with the key.
func jumpHopOf(r *record) (client.Hop, error) {
	hop, err := hopOf(r)
	if err == nil && hop.Auth.KeyID == "" {
		hop.Auth.KeyID = r.text("key_id")
	}
	return hop, err
}

func address(r *record) (string, int, error) {
	host := r.text("host")
	if !validHost(host) {
		return "", 0, refused("host_format", "Invalid host format")
	}
	port := int64(22)
	if v, ok := r.get("port"); ok {
		n, isInt := asInt(v)
		if !isInt || n < 1 || n > 65535 {
			return "", 0, refused("port_range", "Port must be between 1 and 65535")
		}
		port = n
	}
	return pystr.Strip(host), int(port), nil
}

// Endpoint is one SSH endpoint of a user, a saved host ("ssh") or a jump
// host ("jump"). It has the fields of hostkey.Target; the composition root
// passes the list to internal/ssh/hostkey, which this package may not
// import.
type Endpoint struct {
	ID   string
	Name string
	Kind string
	Host string
	Port int
}

// SSHTargets lists the endpoints whose host-key trust the host-key views
// explain: every saved host, then every jump host, as stored. Hosts never
// come from a request, so a global wildcard cannot become an inventory
// oracle.
func (s *Service) SSHTargets(ctx context.Context, owner int64) ([]Endpoint, error) {
	var out []Endpoint
	err := s.DB.Read(ctx, func(tx *store.Tx) error {
		all, err := loadStores(ctx, tx, owner)
		if err != nil {
			return err
		}
		for _, c := range []struct{ key, kind string }{{"profiles", "ssh"}, {"jump_hosts", "jump"}} {
			for i := range all[c.key] {
				r := &all[c.key][i]
				port := 22
				if v, ok := r.get("port"); ok && pyjson.Truthy(v) {
					if n, ok := asInt(v); ok && n >= 1 && n <= 65535 {
						port = int(n)
					}
				}
				out = append(out, Endpoint{ID: r.text("id"), Name: r.text("name"), Kind: c.kind, Host: r.text("host"), Port: port})
			}
		}
		return nil
	})
	if err != nil {
		return nil, classify(err, "Failed to load profiles")
	}
	return out, nil
}
