package terminal

import (
	"bytes"
	"context"
	"slices"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// tmuxGone are the tmux errors that mean the session no longer exists.
var tmuxGone = [][]byte{[]byte("can't find session"), []byte("no server running"), []byte("session not found")}

// inexactTarget reports whether stderr comes from a tmux without exact
// targets. It looks for a session called "=name", and its answer says
// nothing about name.
func inexactTarget(stderr []byte, name string) bool {
	return bytes.Contains(stderr, []byte("="+name))
}

// saysTmuxGone reports whether stderr says that the session name is gone.
func saysTmuxGone(stderr []byte, name string) bool {
	if inexactTarget(stderr, name) {
		return false
	}
	return slices.ContainsFunc(tmuxGone, func(marker []byte) bool { return bytes.Contains(stderr, marker) })
}

// tmuxLost reports whether the host says that a tmux session to reattach
// does not exist. Without a clear answer it is false. After a reboot tmux
// has no socket; that does not count as a confirmed end in killTmux, since
// a server whose socket was only deleted still runs.
func tmuxLost(ctx context.Context, h remoteHost, name string) bool {
	line, err := tmuxTargetCommand("has-session", name)
	if err != nil {
		return false
	}
	status, stderr, err := h.run(ctx, line, tmuxCmdTimeout)
	if err != nil || status == 0 {
		return false
	}
	noSocket := bytes.Contains(stderr, []byte("error connecting to ")) && bytes.Contains(stderr, []byte("(No such file or directory)"))
	return noSocket || saysTmuxGone(stderr, name)
}

// tmuxHas reports whether the host confirms that the tmux session runs.
func tmuxHas(ctx context.Context, h remoteHost, name string) bool {
	runs, known := tmuxRuns(ctx, h, name)
	return runs && known
}

// tmuxRuns reports whether the tmux session runs; known is false when the
// host gave no answer. A tmux without exact targets is asked for its list.
func tmuxRuns(ctx context.Context, h remoteHost, name string) (runs, known bool) {
	line, err := tmuxTargetCommand("has-session", name)
	if err != nil {
		return false, false
	}
	status, stderr, err := h.run(ctx, line, tmuxCmdTimeout)
	if err != nil || status == 0 || !inexactTarget(stderr, name) {
		return err == nil && status == 0, err == nil
	}
	word, err := remotecmd.Word(name)
	if err != nil {
		return false, false
	}
	// grep ends with 1 when no line matches and with more on an error.
	status, _, err = h.run(ctx, tmuxListCommand+word, tmuxCmdTimeout)
	return err == nil && status == 0, err == nil && status <= 1
}

const tmuxListCommand = "tmux list-sessions -F '#{session_name}' | grep -F -x -e "
