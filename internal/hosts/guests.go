package hosts

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store"
)

// guestsField is the member of a saved host that holds the machines of a
// Proxmox node, read on every terminal connection to it:
//
//	{"checked_at": 1765400000.5, "items": [
//		{"vmid": 101, "type": "lxc", "name": "nextcloud", "status": "running",
//		 "macs": ["bc:24:11:00:00:01"], "ips": ["192.0.2.11"]}]}
//
// Like key_exchange it has no column and lives in legacy_extra.
const guestsField = "guests"

// GuestsScript prints the node name and the machines of the cluster, then
// the network lines of the configurations on this node; those below a "["
// belong to snapshots. pvesh answers only root.
const GuestsScript = `uname -n && /usr/bin/pvesh get /cluster/resources --type vm --output-format json || exit 1
printf '\n` + nicsMark + `\n'
set --
for f in /etc/pve/lxc/*.conf /etc/pve/qemu-server/*.conf; do [ -f "$f" ] && set -- "$@" "$f"; done
[ $# -gt 0 ] && awk 'FNR == 1 { old = 0 } /^\[/ { old = 1 } !old && /^(net|ipconfig)[0-9]+:/ { print FILENAME " " $0 }' "$@" 2>/dev/null
exit 0`

// nicsMark separates the machine list from the network lines.
const nicsMark = "webssh-nics"

const (
	guestsTimeout   = 10 * time.Second
	maxGuestsOutput = 256 << 10
	maxGuests       = 200
	minVMID         = 100
	maxVMID         = 999999999
)

// guestName is what a machine name may look like; any other name is
// dropped and the machine shown by its number.
var guestName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// Guest is one container ("lxc") or virtual machine ("qemu").
type Guest struct {
	VMID   int    `json:"vmid"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Status string `json:"status"` // running, stopped or unknown
	// The network cards and fixed addresses in the configuration. They
	// tell which saved host is this machine.
	MACs []string `json:"macs,omitempty"`
	IPs  []string `json:"ips,omitempty"`
}

type guestList struct {
	CheckedAt float64 `json:"checked_at"`
	Items     []Guest `json:"items"`
}

var errGuests = errors.New("unexpected answer to the machine list")

// parseGuests reads the output of GuestsScript: the machines of the node
// itself, without templates, ordered by number.
func parseGuests(out []byte) ([]Guest, error) {
	node, list, ok := strings.Cut(string(out), "\n")
	list, nics, _ := strings.Cut(list, "\n"+nicsMark+"\n")
	node, _, _ = strings.Cut(strings.TrimSpace(node), ".")
	if !ok || node == "" {
		return nil, errGuests
	}
	var rows []struct {
		VMID     int    `json:"vmid"`
		Type     string `json:"type"`
		Name     string `json:"name"`
		Status   string `json:"status"`
		Node     string `json:"node"`
		Template int    `json:"template"`
	}
	if err := json.Unmarshal([]byte(list), &rows); err != nil || rows == nil {
		return nil, errGuests
	}
	guests := []Guest{}
	macs, ips := parseNICs(nics)
	for _, r := range rows {
		g := Guest{VMID: r.VMID, Type: r.Type, Name: r.Name, Status: r.Status, MACs: macs[r.VMID], IPs: ips[r.VMID]}
		if r.Node != node || r.Template != 0 {
			continue
		}
		if !guestName.MatchString(g.Name) {
			g.Name = ""
		}
		if g.Status != "running" && g.Status != "stopped" {
			g.Status = "unknown"
		}
		if g.valid() {
			guests = append(guests, g)
		}
	}
	slices.SortFunc(guests, func(a, b Guest) int { return cmp.Compare(a.VMID, b.VMID) })
	return guests[:min(len(guests), maxGuests)], nil
}

func (g Guest) valid() bool {
	return g.VMID >= minVMID && g.VMID <= maxVMID && (g.Type == "lxc" || g.Type == "qemu") &&
		(g.Name == "" || guestName.MatchString(g.Name)) &&
		(g.Status == "running" || g.Status == "stopped" || g.Status == "unknown") &&
		validMACs(g.MACs) && len(g.IPs) <= maxMACs && !slices.ContainsFunc(g.IPs, func(ip string) bool {
		_, err := netip.ParseAddr(ip)
		return err != nil
	})
}

// storedGuests reads a stored list; ok is false for anything else.
func storedGuests(v jsontext.Value) (guestList, bool) {
	var l guestList
	if v.Kind() != '{' || json.Unmarshal(v, &l) != nil || l.Items == nil || len(l.Items) > maxGuests {
		return guestList{}, false
	}
	return l, !slices.ContainsFunc(l.Items, func(g Guest) bool { return !g.valid() })
}

// guestHost reports whether WebSSH reads and opens the machines of the
// saved host: a Proxmox node by detection, not by a chosen icon, with
// root as the login.
func guestHost(r *record) bool {
	platform, _ := r.str("detected_platform")
	user, _ := r.str("username")
	icon, _ := r.str("platform_icon")
	return platform == "proxmox" && user == "root" && (icon == "" || icon == "auto")
}

func collectGuests(ctx context.Context, conn DetectConn) ([]Guest, error) {
	cmd, err := remotecmd.Script(GuestsScript, false)
	if err != nil {
		return nil, err
	}
	cmd.Timeout, cmd.MaxOutput = guestsTimeout, maxGuestsOutput
	res, err := remotecmd.Run(ctx, conn, cmd)
	if err != nil {
		return nil, err
	}
	if res.ExitStatus != 0 || res.Truncated {
		return nil, errGuests
	}
	return parseGuests(res.Stdout)
}

// guestsRead names a saved host whose machines are read.
type guestsRead struct {
	owner int64
	id    string
}

// Machines reads the machines of a Proxmox host again over a connection
// that is in use, and returns at once. A reading that is under way is enough.
func (d *Detector) Machines(ctx context.Context, owner int64, id string, login Login, conn DetectConn) {
	d.start(ctx, id, conn, func(rctx context.Context) {
		key := guestsRead{owner, id}
		if _, busy := d.reading.LoadOrStore(key, true); busy {
			return
		}
		defer d.reading.Delete(key)
		d.refreshGuests(rctx, owner, id, login, conn)
	})
}

// refreshGuests reads the machines of a Proxmox node and stores them. A
// failure keeps the list of the last connection with its time.
func (d *Detector) refreshGuests(ctx context.Context, owner int64, id string, ep Login, conn DetectConn) {
	r, err := d.Hosts.profile(ctx, owner, id, ep)
	if err != nil || r == nil || !guestHost(r) {
		return
	}
	guests, err := collectGuests(ctx, conn)
	if err == nil {
		err = d.Hosts.cacheGuests(context.WithoutCancel(ctx), owner, id, ep, guests, d.clock())
	}
	if err != nil {
		d.logger().DebugContext(ctx, "machines of the Proxmox host not updated", "profile_id", id, "error", err)
		return
	}
	d.notify(owner, protocol.TypeDiscoveryPlatform, protocol.DiscoveryPlatform{ProfileID: id})
}

func (s *Service) cacheGuests(ctx context.Context, owner int64, id string, ep Login, guests []Guest, now time.Time) error {
	value, err := json.Marshal(guestList{CheckedAt: float64(now.UnixMicro()) / 1e6, Items: guests})
	if err != nil {
		return err
	}
	_, _, _, err = s.changeProfile(ctx, owner, id, ep, func(r *record) bool {
		if !guestHost(r) {
			return false
		}
		r.set(guestsField, value)
		return true
	}, guestsField)
	return err
}

// GuestName checks that the containers of owner's saved host may be
// opened and returns the name of container vmid, "" when it is not in the
// list of the last connection.
func (s *Service) GuestName(ctx context.Context, owner int64, profileID string, vmid int) (string, error) {
	var name string
	err := s.DB.Read(ctx, func(tx *store.Tx) error {
		profiles, err := load(ctx, tx, profileTable, owner)
		if err != nil {
			return err
		}
		i := find(profiles, profileID)
		if i < 0 {
			return errProfileNotFound
		}
		if vmid < minVMID || vmid > maxVMID || !guestHost(&profiles[i]) {
			return fault.New(fault.InvalidValue, "This host does not offer containers.")
		}
		v, _ := profiles[i].get(guestsField)
		l, _ := storedGuests(v)
		for _, g := range l.Items {
			if g.VMID != vmid {
				continue
			}
			if g.Type != "lxc" {
				return fault.New(fault.InvalidValue, "Only containers can be opened.")
			}
			name = g.Name
		}
		return nil
	})
	return name, classify(err, "Failed to load profiles")
}
