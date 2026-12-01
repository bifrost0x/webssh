package terminal

import (
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// startupTimeout bounds the delivery of the startup commands to the
// shell; a write that does not finish by then fails the connect.
const startupTimeout = 10 * time.Second

// errStartupFailed is a connect whose startup commands did not reach the
// shell, as "Connection failed" in the Python release.
var errStartupFailed = fault.New(fault.SSHProtocol, "Connection failed")

// queueStartup puts the startup commands in front of all input and
// returns the channel that reports their delivery. It runs before start,
// so the queue is empty; text that does not fit the queue is refused by
// the protocol bound before it gets here.
func (s *Session) queueStartup(b []byte) <-chan error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startup = make(chan error, 1)
	select {
	case s.stdin <- b:
		s.queued += len(b)
		s.prompt.input(b)
	default:
	}
	return s.startup
}

// startupFailed reports the first write of the writer, which is the
// startup commands when queueStartup ran, and whether that write failed.
// Only the writer calls it, after start.
func (s *Session) startupFailed(err error) bool {
	if s.startup == nil {
		return false
	}
	s.startup <- err
	s.startup = nil
	return err != nil
}

// awaitStartup waits until the startup commands reached the shell. A
// failed or stuck write, or a session that ended first, fails the
// connect, as the Python release did; the caller then discards the
// session, which ends a tmux session it created.
func (s *Session) awaitStartup(delivered <-chan error) error {
	timer := time.NewTimer(startupTimeout)
	defer timer.Stop()
	select {
	case err := <-delivered:
		if err != nil {
			s.m.log.Warn("terminal startup commands not delivered", "session", s.id, "err", err)
			return errStartupFailed
		}
		return nil
	case <-s.done:
		return errStartupFailed
	case <-timer.C:
		s.m.log.Warn("terminal startup commands not delivered in time", "session", s.id)
		return errStartupFailed
	}
}
