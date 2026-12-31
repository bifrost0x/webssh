package terminal

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/pystr"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// GuestHosts decides whether the containers of owner's saved host may be
// opened and names one of them ("" when unknown); hosts.Service provides
// it. The answer is an error for any host but a detected Proxmox node
// with root as the login.
type GuestHosts interface {
	GuestName(ctx context.Context, owner int64, profileID string, vmid int) (string, error)
}

// guestPlan is the container a session runs in: one of a Proxmox host by
// its number, or one of Docker by its name. Such a session is a terminal
// only: SessionConn refuses it, since files, samples and operations would
// reach the host and not the container.
type guestPlan struct {
	vmid   int
	name   string // of the Proxmox container, if known
	docker string
}

func (g guestPlan) inside() bool { return g.vmid != 0 || g.docker != "" }

// auditKV names the container in audit events.
func (g guestPlan) auditKV() []any {
	switch {
	case g.vmid != 0:
		return []any{"guest", g.vmid}
	case g.docker != "":
		return []any{"container", g.docker}
	}
	return nil
}

// describe puts the container into the description of its session.
func (g guestPlan) describe(info *protocol.SessionInfo) {
	info.Guest, info.GuestName, info.Container = g.vmid, g.name, g.docker
	if g.docker != "" {
		info.Guest, info.GuestName = protocol.ContainerGuest, g.docker
	}
}

// guestOf is the container of a session.
func guestOf(info protocol.SessionInfo) guestPlan {
	if info.Container != "" {
		return guestPlan{docker: info.Container}
	}
	return guestPlan{vmid: info.Guest, name: info.GuestName}
}

// planGuest checks a request for a container. It never becomes a shell on
// the host: what cannot run in the container is refused.
func (m *Manager) planGuest(ctx context.Context, owner int64, req protocol.OpenTarget) (guestPlan, error) {
	if req.Container != "" {
		return m.planContainer(req)
	}
	if req.Guest == 0 {
		return guestPlan{}, nil
	}
	if req.ProfileID == "" || req.UseTmux || req.UseHerdr || req.Startup != nil {
		return guestPlan{}, invalid("A container opens only from a saved host, without tmux, Herdr or startup commands.")
	}
	if m.guests == nil || m.dialHost == nil {
		return guestPlan{}, fault.New(fault.NotAvailable, "")
	}
	name, err := m.guests.GuestName(ctx, owner, req.ProfileID, req.Guest)
	return guestPlan{vmid: req.Guest, name: name}, err
}

// openGuest runs the container's root shell as the program of the session.
// The number is the only variable part of the line.
func openGuest(ctx context.Context, h remoteHost, g guestPlan, rows, cols int) (client.Shell, error) {
	return h.commandShell(ctx, "/usr/sbin/pct enter "+strconv.Itoa(g.vmid), rows, cols)
}

// dockerName is the form Docker gives container names.
var dockerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// planContainer checks a request for a Docker container. It needs no
// saved host: the program runs with the rights of the login, which could
// start it from its shell as well.
func (m *Manager) planContainer(req protocol.OpenTarget) (guestPlan, error) {
	if req.Guest != 0 || req.UseTmux || req.UseHerdr || req.Startup != nil {
		return guestPlan{}, invalid("A container opens without tmux, Herdr or startup commands.")
	}
	if !dockerName.MatchString(req.Container) {
		return guestPlan{}, invalid("The name of the container is invalid.")
	}
	if m.dialHost == nil {
		return guestPlan{}, fault.New(fault.NotAvailable, "")
	}
	return guestPlan{docker: req.Container}, nil
}

const containerProbeTimeout = 20 * time.Second

// The engine is the one the service map reads: the local socket, whatever
// the account set for its own docker command. The lines hold no "!" and no
// backslash, which csh and fish read inside single quotes.
const (
	dockerSocket = `PATH=$PATH:/usr/local/bin:/usr/bin:/bin:/snap/bin; export PATH; unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG; ` +
		`s=/var/run/docker.sock; [ -S "$s" ] || s=$XDG_RUNTIME_DIR/docker.sock; ` +
		// A container that never answers must not leave commands behind on the host.
		// Old BusyBox versions want another form of timeout and do without.
		`w=; timeout -s KILL 10 true >/dev/null 2>&1 && w="timeout -s KILL 10"; `
	// Docker also takes the beginning of an ID for a name: "db" may name
	// another container once the one called so is gone. The answer is the
	// full ID of the container with exactly this name (Podman's has no "/").
	// A container without a shell cannot be opened, and the message of
	// Docker about it would only flash by.
	containerProbe = `sh -c '` + dockerSocket + `[ -S "$s" ] && command -v docker >/dev/null || exit 41; ` +
		`$w docker -H "unix://$s" ps -q >/dev/null 2>&1 || exit 42; ` +
		`r=$($w docker -H "unix://$s" inspect --type container --format "{{.State.Status}} {{.Id}} {{.Name}}" -- "$1" 2>/dev/null) || exit 43; ` +
		`n=$1; set -- $r; [ "$3" = "/$n" ] || [ "$3" = "$n" ] || exit 43; ` +
		`[ "$1" = running ] || exit 44; ` +
		`$w docker -H "unix://$s" exec "$2" sh -c : >/dev/null 2>&1 </dev/null || exit 45; echo "webssh:$2" >&2' webssh `
	// Docker leaves a program it started running when its client goes, so
	// the line ends it afterwards. The detach keys are ones nobody types:
	// the default would swallow Ctrl-P.
	containerShell = `sh -c '` + dockerSocket + `t=$$-$(date +%s); n=$1; k=$3; ` +
		`end() { trap "" HUP TERM; $w docker -H "unix://$s" exec "$n" sh -c "$k" webssh "$t" >/dev/null 2>&1 </dev/null; }; trap : HUP TERM; ` +
		`docker -H "unix://$s" exec -it --detach-keys "ctrl-^,ctrl-_,ctrl-^,ctrl-_" -e "WEBSSH_TERMINAL=$t" "$n" sh -c "$2"; ` +
		`r=$?; end; exit $r' webssh `
	// The shell notes its own number behind the mark. What it starts inherits
	// the mark but has another number.
	containerLogin = `'export WEBSSH_TERMINAL=$WEBSSH_TERMINAL.$$.; command -v bash >/dev/null 2>&1 && exec bash; exec sh'`
	// The shell is hung up on like at the end of any terminal; what ignores
	// that stays.
	containerHangup = `'for f in $(grep -ls "WEBSSH_TERMINAL=$1[.]" /proc/[0-9]*/environ); do ` +
		`p=${f#/proc/}; p=${p%/environ}; grep -qs "WEBSSH_TERMINAL=$1[.]$p[.]" "$f" && kill -HUP "$p"; done'`
)

// containerRefusals are the exit codes of containerProbe.
var containerRefusals = map[int]error{
	41: fault.Refused(fault.NotAvailable, "container_engine", "Docker was not found on the host."),
	42: fault.Refused(fault.NotAvailable, "container_denied", "The SSH user may not use Docker on the host."),
	43: fault.Refused(fault.NotAvailable, "container_missing", "The container no longer exists."),
	44: fault.Refused(fault.NotAvailable, "container_stopped", "The container is not running."),
	45: fault.Refused(fault.NotAvailable, "container_no_shell", "The container has no shell to open."),
}

// containerID finds the full ID containerProbe reports. A login shell may
// write to the same stream.
var containerID = regexp.MustCompile(`(?m)^webssh:([0-9a-f]{64})\r?$`)

var errContainer = fault.Refused(fault.NotAvailable, "container_failed", "The container could not be opened.")

// openContainer runs a shell of the container as the program of the
// session. The name and the ID it stands for are the only variable parts of
// the lines.
func openContainer(ctx context.Context, h remoteHost, g guestPlan, rows, cols int) (client.Shell, error) {
	name, err := remotecmd.Word(g.docker)
	if err != nil {
		return nil, err
	}
	status, report, err := h.run(ctx, containerProbe+name, containerProbeTimeout)
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		return nil, errContainer
	case status != 0:
		if refused := containerRefusals[status]; refused != nil {
			return nil, refused
		}
		return nil, errContainer
	}
	id := containerID.FindSubmatch(report)
	if id == nil {
		return nil, errContainer
	}
	return h.commandShell(ctx, containerLine(string(id[1])), rows, cols)
}

var errContainerMoved = fault.Refused(fault.NotAvailable, "container_moved", "The saved host leads to another server now. Connect to it first.")

// checkContainerHost refuses a container on another server than the one the
// page names: the saved host may have changed since, and a container of the
// same name there is another one.
func checkContainerHost(req protocol.OpenTarget, target client.Target) error {
	if req.Container == "" || req.ProfileID == "" || req.Host == "" {
		return nil
	}
	port := req.Port
	if port == 0 {
		port = 22
	}
	named, _, err := pystr.CanonicalHost(req.Host)
	saved, _, savedErr := pystr.CanonicalHost(target.Hop.Host)
	same := strings.EqualFold(req.Host, target.Hop.Host) || err == nil && savedErr == nil && named == saved
	if !same || port != target.Hop.Port {
		return errContainerMoved
	}
	return nil
}

func containerLine(id string) string {
	return containerShell + id + " " + containerLogin + " " + containerHangup
}
