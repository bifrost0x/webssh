package settings

import (
	"context"
	"encoding/json/jsontext"
	"maps"
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// Settings the upgrade derives from the behaviour of the Python release. An installation without a
// row gets the secure default of this release; the upgrade writes the
// previous behaviour as an explicit, visible setting and lists it in the
// migration report. The keys contain a dot, which no key the Python
// release writes does; ImportApp skips a legacy key of the same name.
const (
	// PolicyDiscovery grants host discovery per role. The
	// value is an object of role names to booleans. HOST_DISCOVERY_ENABLED
	// stays the ceiling. Default: no role but administrators.
	PolicyDiscovery = "permission.hosts.discovery"
	// PolicyReachability grants the overview reachability check per role, same form and default.
	PolicyReachability = "permission.hosts.reachability"
	// PolicyOriginIgnoreScheme compares only host and port of a realtime
	// origin with the application's own, for installations behind a
	// TLS-terminating proxy that is not trusted. Default false.
	PolicyOriginIgnoreScheme = "origin.ignore_scheme"
	// PolicyLegacySSHAlgorithms offers ssh-rsa with SHA-1, SHA-1 key
	// exchange, aes128-cbc and 3des-cbc to every host at the lowest
	// priority, as paramiko did. Default false: new
	// installations enable them per host.
	PolicyLegacySSHAlgorithms = "ssh.legacy_algorithms"
	// PolicyTailnetFollowsSwitch applies the tailnet rule of the network
	// policy only while TAILSCALE_SSH_ENABLED is on, as the Python release
	// did. Default false: a host on the tailnet refuses
	// ordinary SSH to tailnet nodes whether or not the switch is on.
	PolicyTailnetFollowsSwitch = "netpolicy.tailnet_follows_switch"
	// PolicyRequirePostQuantum offers only the hybrid post-quantum key
	// exchange to every host, on top of the per-host setting. The
	// administrator sets it (ssh_require_post_quantum); the upgrade never
	// writes it. Default false.
	PolicyRequirePostQuantum = "ssh.require_post_quantum"
	// PolicyHostSharing lets accounts share their saved hosts with other
	// accounts. The administrator sets it (host_sharing_enabled); the
	// upgrade never writes it. Default false.
	PolicyHostSharing = "hosts.sharing"
	// PolicyServiceMap shows accounts the service map of a connected host.
	// The administrator sets it (service_map_enabled); the upgrade never
	// writes it. Default true: a reading needs a session the account has
	// open and the rights of its SSH user.
	PolicyServiceMap = "hosts.service_map"
)

// RoleUser is the role of every account that is not an administrator.
const RoleUser = "user"

var policyKeys = []string{PolicyDiscovery, PolicyReachability, PolicyOriginIgnoreScheme, PolicyLegacySSHAlgorithms, PolicyTailnetFollowsSwitch, PolicyRequirePostQuantum, PolicyHostSharing, PolicyServiceMap}

// Policy is the effective state of the derived settings.
type Policy struct {
	// Discovery and Reachability are the roles granted the permission.
	Discovery    []string
	Reachability []string
	// OriginIgnoreScheme, LegacySSHAlgorithms, TailnetFollowsSwitch,
	// RequirePostQuantum, HostSharing and ServiceMap are the switches above.
	OriginIgnoreScheme   bool
	LegacySSHAlgorithms  bool
	TailnetFollowsSwitch bool
	RequirePostQuantum   bool
	HostSharing          bool
	ServiceMap           bool
}

// Granted reports whether role holds a permission of roles; an
// administrator always does.
func Granted(roles []string, role string, admin bool) bool {
	return admin || slices.Contains(roles, role)
}

func policyOf(rows map[string]appRow) Policy {
	roles := func(key string) []string {
		r, ok := rows[key]
		if !ok {
			return nil
		}
		members, _ := asObject(r.value)
		var out []string
		for _, m := range members {
			if v, ok := asBool(m.value); ok && v {
				out = append(out, m.name)
			}
		}
		slices.Sort(out)
		return out
	}
	// A stored value that is no boolean counts as off, whatever the default.
	flagOr := func(key string, def bool) bool {
		r, ok := rows[key]
		if !ok {
			return def
		}
		v, _ := asBool(r.value)
		return v
	}
	flag := func(key string) bool { return flagOr(key, false) }
	return Policy{
		Discovery:            roles(PolicyDiscovery),
		Reachability:         roles(PolicyReachability),
		OriginIgnoreScheme:   flag(PolicyOriginIgnoreScheme),
		LegacySSHAlgorithms:  flag(PolicyLegacySSHAlgorithms),
		TailnetFollowsSwitch: flag(PolicyTailnetFollowsSwitch),
		RequirePostQuantum:   flag(PolicyRequirePostQuantum),
		HostSharing:          flag(PolicyHostSharing),
		ServiceMap:           flagOr(PolicyServiceMap, true),
	}
}

// Legacy describes the behaviour of the Python installation that the
// upgrade carries over. The migration fills it from the legacy data and
// configuration.
type Legacy struct {
	// KeepLegacyScheme is realtime.KeepLegacySchemeRule evaluated once
	// for the legacy configuration.
	KeepLegacyScheme bool
}

// switchOf is the state of an administrator switch of policySwitches.
func (p Policy) switchOf(key string) bool {
	switch key {
	case PolicyRequirePostQuantum:
		return p.RequirePostQuantum
	case PolicyHostSharing:
		return p.HostSharing
	case PolicyServiceMap:
		return p.ServiceMap
	}
	return false
}

// Materialised is one derived setting as the migration report lists it
// (materialised_settings).
type Materialised struct {
	Setting  string `json:"setting"`
	Value    string `json:"value"`
	Rule     string `json:"rule"`
	Evidence string `json:"evidence"`
}

// MaterialisePolicies writes the derived settings of an existing
// installation in the migration transaction and returns them for the
// report. It is not called for a new installation.
//
// Discovery and the reachability check were open to every signed-in
// account, paramiko offered the old SSH algorithms to every host and the
// tailnet rule depended on the Tailscale SSH switch, so those are always
// written. The origin rule is written only where the
// legacy configuration needed it.
func MaterialisePolicies(ctx context.Context, tx *store.Tx, l Legacy, nowUS int64) ([]Materialised, error) {
	items := []struct {
		key, rule, evidence string
		value               jsontext.Value
		display             string
		when                bool
	}{
		{PolicyDiscovery, "3.3 discovery access", "every signed-in account could start host discovery",
			jsontext.Value(`{"user":true}`), "granted to role user", true},
		{PolicyReachability, "3.3 reachability access", "every signed-in account could run the reachability check",
			jsontext.Value(`{"user":true}`), "granted to role user", true},
		{PolicyLegacySSHAlgorithms, "3.3 SSH algorithms", "the Python release offered ssh-rsa, SHA-1 key exchange and CBC ciphers to every host",
			jsontext.Value("true"), "enabled for every host", true},
		{PolicyOriginIgnoreScheme, "3.3 origin rule", "CORS_ORIGINS=* without trusted proxies compared only host and port",
			jsontext.Value("true"), "scheme not compared", l.KeepLegacyScheme},
		{PolicyTailnetFollowsSwitch, "3.3 tailnet rule", "the Python release blocked ordinary SSH to tailnet nodes only while TAILSCALE_SSH_ENABLED was true",
			jsontext.Value("true"), "tailnet rule only with Tailscale SSH enabled", true},
	}
	var out []Materialised
	for _, it := range items {
		if !it.when {
			continue
		}
		if err := putApp(ctx, tx, it.key, it.value, SourceMaterialised, it.rule, nowUS); err != nil {
			return nil, err
		}
		out = append(out, Materialised{Setting: it.key, Value: it.display, Rule: it.rule, Evidence: it.evidence})
	}
	return out, nil
}

// MaterialisedSettings lists the stored derived settings, for the start
// warning and the administrator hint.
func (a App) MaterialisedSettings() []Materialised {
	var out []Materialised
	for _, key := range slices.Sorted(maps.Keys(a.rows)) {
		r := a.rows[key]
		if r.source == SourceMaterialised {
			out = append(out, Materialised{Setting: key, Value: string(r.value), Rule: r.rule})
		}
	}
	return out
}
