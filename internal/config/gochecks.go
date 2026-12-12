package config

import (
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/pystr"
)

// goChecks adds what the Go release reads beyond config.py.
func goChecks(p *parser, c *Config, lookup LookupFunc) {
	cidrs, err := parseProxyCIDRs(p.raw("TRUSTED_PROXY_CIDRS", ""))
	if err != nil {
		p.fail(err)
		return
	}
	c.Proxies.CIDRs = cidrs
	for _, cidr := range cidrs {
		switch {
		case cidr.Bits() == 0:
			p.warn(WarnProxy, "TRUSTED_PROXY_CIDRS", "%s trusts forwarding headers from every address", cidr)
		case cidr.Addr().Is4In6() && cidr.Bits() == 96:
			// Peers are compared in their IPv4 form, so the mapped
			// range is 0.0.0.0/0.
			p.warn(WarnProxy, "TRUSTED_PROXY_CIDRS", "%s trusts forwarding headers from every IPv4 address", cidr)
		}
	}
	switch {
	case c.Proxies.Hops > 0 && len(cidrs) == 0 && c.Profile == ProfileProduction:
		// The Python release had no such variable, so the
		// production profile warns instead of refusing to start: the
		// shipped overlay publishes the port on loopback only, and the
		// address the proxy connects from depends on the Docker network.
		p.warn(WarnProxy, "TRUSTED_PROXY_CIDRS", "is required beside TRUSTED_PROXIES in the production profile: without it forwarding headers are trusted from every client that reaches the port directly, so a client can choose the address used for sign-in limits and audit; set it to the addresses of the proxy")
	case c.Proxies.Hops > 0 && len(cidrs) == 0:
		p.warn(WarnProxy, "TRUSTED_PROXIES", "forwarding headers are trusted from every client that reaches the port directly, so a client can choose the address used for sign-in limits and audit; set TRUSTED_PROXY_CIDRS to the addresses of the proxy")
	case c.Proxies.Hops == 0 && len(cidrs) > 0:
		p.warn(WarnProxy, "TRUSTED_PROXY_CIDRS", "has no effect while TRUSTED_PROXIES is 0")
	}
	if c.Origins.AllowAny {
		if c.Origins.SkipSameOrigin {
			p.warn(WarnOrigin, "SOCKETIO_ALLOW_ANY_ORIGIN", "realtime connections from any web page are accepted; list the trusted origins in CORS_ORIGINS instead")
		} else {
			const msg = "with the wildcard, realtime connections are accepted only from the address WebSSH itself is served from"
			if c.Profile == ProfileHomelab && !c.Debug {
				p.homelab(WarnOrigin, "CORS_ORIGINS", msg)
			} else {
				p.warn(WarnOrigin, "CORS_ORIGINS", "%s", msg)
			}
		}
	}
	c.Files.LocalSourcesFile = pystr.Strip(p.raw("LOCAL_SOURCES_FILE", ""))
	if f := c.Files.LocalSourcesFile; f != "" && !strings.HasPrefix(f, "/") {
		p.fail(fmt.Errorf("LOCAL_SOURCES_FILE must be an absolute path, got %q", f))
		return
	}
	c.Listen = parseListen(p, lookup)
	c.CABundle = caBundle(lookup)
	usageWarnings(p, c)
	archiveWarnings(p, c)
	tailscaleWarnings(p, c)
	if w, ok := timeZoneWarning(lookup, loadZone); ok {
		p.warns = append(p.warns, w)
	}
}

// tailscaleWarnings names a Tailscale SSH setup without a remote-user
// filter. An empty TAILSCALE_SSH_ALLOWED_REMOTE_USERS lets a connection
// use every OS user the tailnet policy allows, as in the Python release;
// that stays, the start only says so.
func tailscaleWarnings(p *parser, c *Config) {
	if c.Network.TailscaleSSHEnabled && len(c.Network.Tailscale.AllowedRemoteUsers) == 0 {
		p.warn(WarnAccess, "TAILSCALE_SSH_ALLOWED_REMOTE_USERS", "is empty: Tailscale SSH connections may log in as any remote user the tailnet policy permits, root included; set it to the users WebSSH should use")
	}
}

// archiveWarnings names archive limits that make folder downloads fail or
// shrink, as the Python release did at start-up
// (_warn_about_folder_archive_limits). The limit itself is enforced when
// an archive is built.
func archiveWarnings(p *parser, c *Config) {
	limit := c.Files.Transfers.MaxArchive
	temp := c.Quotas["temp_bytes"].PerUser
	switch {
	case limit <= 0:
		p.warn(WarnLimit, "MAX_ZIP_DOWNLOAD_SIZE", "is not positive (%d); every folder download will be rejected", limit)
	case limit > temp:
		p.warn(WarnLimit, "MAX_ZIP_DOWNLOAD_SIZE", "(%d) exceeds QUOTA_TEMP_BYTES_PER_USER (%d); folder archives built on this server are limited to the temporary storage quota", limit, temp)
	}
}

// parseProxyCIDRs reads TRUSTED_PROXY_CIDRS, a list of networks or single
// addresses separated by commas. The variable is new in the Go release, so
// it is strict: an entry that is not an exact network stops the start.
func parseProxyCIDRs(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		entry := pystr.Strip(part)
		if entry == "" {
			continue
		}
		var prefix netip.Prefix
		var err error
		if strings.Contains(entry, "/") {
			prefix, err = netip.ParsePrefix(entry)
			if err == nil && prefix != prefix.Masked() {
				err = fmt.Errorf("host bits are set")
			}
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(entry)
			if err == nil && addr.Zone() != "" {
				err = fmt.Errorf("zones are not allowed")
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if err != nil {
			return nil, configError("TRUSTED_PROXY_CIDRS", fmt.Sprintf("CONFIGURATION ERROR: TRUSTED_PROXY_CIDRS must list IP networks or addresses separated by commas: %s", pyRepr(entry)))
		}
		if !containsPrefix(out, prefix) {
			out = append(out, prefix)
		}
	}
	return out, nil
}

var maxPort = big.NewInt(65535)

// parseListen reads HOST and PORT like start.py of the Python release.
// The container ignored both and listened on 0.0.0.0:5000, so a PORT that
// start.py would reject is reported and replaced by 5000 instead of
// stopping the start.
func parseListen(p *parser, lookup LookupFunc) Listen {
	l := Listen{Host: "127.0.0.1", Port: 5000}
	if v, ok := lookup("HOST"); ok {
		l.Host = v
	}
	raw, ok := lookup("PORT")
	if !ok {
		return l
	}
	v, parsed := pyInt(raw)
	if !parsed || v.Sign() < 0 || v.Cmp(maxPort) > 0 {
		p.warn(WarnQuirk, "PORT", "the value %q is not a port number; 5000 is used", raw)
		return l
	}
	if !canonicalInt(raw, v) {
		p.warn(WarnQuirk, "PORT", "the value %q is read as %s, as in the Python release", raw, v)
	}
	l.Port = int(v.Int64())
	return l
}

// CABundle is the extra trust anchor location of REQUESTS_CA_BUNDLE or
// CURL_CA_BUNDLE (requests: the first that is not empty). The Python
// release replaced its trust store with it; the Go release adds it to the
// system trust store, so a private certificate authority keeps working.
type CABundle struct {
	Path     string
	Variable string
}

func caBundle(lookup LookupFunc) CABundle {
	for _, name := range []string{"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"} {
		if v, ok := lookup(name); ok && v != "" {
			return CABundle{Path: v, Variable: name}
		}
	}
	return CABundle{}
}

// maxZoneFile bounds a zone file named in TZ.
const maxZoneFile = 4 << 20

// loadZone is the time zone lookup of the Go runtime for TZ.
func loadZone(name string) error {
	if strings.HasPrefix(name, "/") {
		data, err := readBounded(name, maxZoneFile)
		if err != nil {
			return err
		}
		_, err = time.LoadLocationFromTZData(name, data)
		return err
	}
	_, err := time.LoadLocation(name)
	return err
}

// timeZoneWarning reports a TZ the Go runtime cannot load.
// Go then uses UTC; glibc also accepts POSIX rules such as
// "CET-1CEST,M3.5.0,M10.5.0/3", which Go does not.
func timeZoneWarning(lookup LookupFunc, load func(string) error) (Warning, bool) {
	tz, ok := lookup("TZ")
	if !ok || tz == "" {
		return Warning{}, false
	}
	name := strings.TrimPrefix(tz, ":")
	if name == "" || name == "UTC" {
		return Warning{}, false
	}
	if err := load(name); err == nil {
		return Warning{}, false
	}
	msg := fmt.Sprintf("the time zone %q cannot be loaded; times are shown in UTC", tz)
	if strings.ContainsAny(name, "0123456789") && (strings.Contains(name, ",") || !strings.Contains(name, "/")) {
		msg += "; POSIX time zone rules are not supported, use a name such as Europe/Berlin"
	}
	return Warning{Kind: WarnTimeZone, Variable: "TZ", Message: msg}, true
}
