package hosts

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// macsField is the member of a saved host that holds the addresses of its
// own network cards:
//
//	{"checked_at": 1765400000.5, "macs": ["bc:24:11:00:00:01"]}
//
// A machine of a Proxmox node has the same address in its configuration
// there, so the overview knows where the host runs whatever name, address
// or route it was saved with. Like guests it lives in legacy_extra.
const macsField = "network_cards"

// maxMACs bounds the network cards and the fixed addresses of one machine.
const maxMACs = 16

// MACsScript prints the network cards, without bridges and the host ends of
// containers.
const MACsScript = `for d in /sys/class/net/*; do
  case "${d##*/}" in lo|docker*|br-*|veth*|virbr*|cni*|cali*|flannel*) continue ;; esac
  if read -r mac 2>/dev/null <"$d/address"; then printf 'mac=%s\n' "$mac"; fi
done
exit 0`

var (
	macPattern    = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	nicLine       = regexp.MustCompile(`^/etc/pve/(?:lxc|qemu-server)/([0-9]{3,9})\.conf (net|ipconfig)[0-9]+: *(.*)$`)
	errMACs       = errors.New("unexpected answer to the network card list")
	nullMAC       = "00:00:00:00:00:00"
	macsTimeout   = 5 * time.Second
	maxMACsOutput = 8 << 10
)

type macList struct {
	CheckedAt float64  `json:"checked_at"`
	MACs      []string `json:"macs"`
}

func validMACs(macs []string) bool {
	return len(macs) <= maxMACs && !slices.ContainsFunc(macs, func(m string) bool { return !macPattern.MatchString(m) })
}

func storedMACs(v jsontext.Value) (macList, bool) {
	var l macList
	if v.Kind() != '{' || json.Unmarshal(v, &l) != nil || l.MACs == nil {
		return macList{}, false
	}
	return l, validMACs(l.MACs)
}

// add appends value to list unless it is there or the list is full.
func add(list []string, value string) []string {
	if len(list) >= maxMACs || slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

// parseNICs reads the network lines of GuestsScript: the network cards and
// fixed addresses by machine number. Anything else is left out.
func parseNICs(text string) (macs, ips map[int][]string) {
	macs, ips = map[int][]string{}, map[int][]string{}
	for line := range strings.Lines(text) {
		m := nicLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
		if m == nil {
			continue
		}
		id, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		for option := range strings.SplitSeq(m[3], ",") {
			key, value, _ := strings.Cut(strings.TrimSpace(option), "=")
			if key == "ip" || key == "ip6" {
				host, _, _ := strings.Cut(value, "/")
				if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
					ips[id] = add(ips[id], addr.String())
				}
			} else if mac := strings.ToLower(value); m[2] == "net" && macPattern.MatchString(mac) {
				macs[id] = add(macs[id], mac)
			}
		}
	}
	return macs, ips
}

func parseMACs(out []byte) []string {
	macs := []string{}
	for line := range strings.Lines(string(out)) {
		mac, ok := strings.CutPrefix(strings.TrimSpace(line), "mac=")
		if mac = strings.ToLower(mac); ok && mac != nullMAC && macPattern.MatchString(mac) {
			macs = add(macs, mac)
		}
	}
	return macs
}

// macsNeeded reports whether the network cards of the saved host id are
// read: it was detected as a machine, not by a chosen icon, they were not
// read within a week, and the account has a Proxmox node it may run on.
func macsNeeded(profiles []record, id string, now time.Time) bool {
	i := find(profiles, id)
	if i < 0 || !slices.ContainsFunc(profiles, func(r record) bool { return r.has(guestsField) && guestHost(&r) }) {
		return false
	}
	r := &profiles[i]
	virt, _ := r.str("detected_virt")
	icon, _ := r.str("platform_icon")
	if (virt != "vm" && virt != "lxc") || (icon != "" && icon != "auto") {
		return false
	}
	v, _ := r.get(macsField)
	l, ok := storedMACs(v)
	age := float64(now.UnixMicro())/1e6 - l.CheckedAt
	return !ok || age < 0 || age >= IdentityRefresh.Seconds()
}

// refreshMACs reads the network cards of a saved host that may be a machine
// of a saved Proxmox node. A failure keeps what was read before.
func (d *Detector) refreshMACs(ctx context.Context, owner int64, id string, ep Login, conn DetectConn) {
	if ctx.Err() != nil {
		return
	}
	profiles, err := d.Hosts.profiles(ctx, owner)
	if err != nil || !macsNeeded(profiles, id, d.clock()) {
		return
	}
	cmd, err := remotecmd.Script(MACsScript, false)
	if err == nil {
		cmd.Timeout, cmd.MaxOutput = macsTimeout, maxMACsOutput
		var res remotecmd.Result
		if res, err = remotecmd.Run(ctx, conn, cmd); err == nil {
			if res.ExitStatus != 0 || res.Truncated {
				err = errMACs
			} else {
				err = d.Hosts.cacheMACs(context.WithoutCancel(ctx), owner, id, ep, parseMACs(res.Stdout), d.clock())
			}
		}
	}
	if err != nil {
		d.logger().DebugContext(ctx, "network cards of the host not updated", "profile_id", id, "error", err)
		return
	}
	d.notify(owner, protocol.TypeDiscoveryPlatform, protocol.DiscoveryPlatform{ProfileID: id})
}

func (s *Service) cacheMACs(ctx context.Context, owner int64, id string, ep Login, macs []string, now time.Time) error {
	value, err := json.Marshal(macList{CheckedAt: float64(now.UnixMicro()) / 1e6, MACs: macs})
	if err != nil {
		return err
	}
	_, _, _, err = s.changeProfile(ctx, owner, id, ep, func(r *record) bool {
		r.set(macsField, value)
		return true
	}, macsField)
	return err
}
