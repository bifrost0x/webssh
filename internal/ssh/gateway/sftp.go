package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

// OpenWithPrompts is the Quick SFTP variant of the setup: it keeps a
// temporary PTY channel open so the gateway can show its prompts while
// open (normally the SFTP subsystem on a second channel) runs. The PTY is
// closed before returning. Targets must allow two channels during setup,
// as documented for the Python version.
func OpenWithPrompts[T any](ctx context.Context, newSession func() (Session, error), a *Attempt,
	open func(context.Context) (T, error)) (T, error) {
	var zero T
	ctx, cancel := context.WithTimeout(ctx, SetupTimeout)
	defer cancel()
	if err := a.StartSetup(); err != nil {
		return zero, err
	}

	pty, err := newSession()
	if err != nil {
		return zero, fmt.Errorf("gateway: open prompt channel: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = pty.Close() })
	defer stop()
	if err := pty.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		_ = pty.Close()
		return zero, fmt.Errorf("gateway: request pty: %w", cancelled(ctx, err))
	}
	stdin, err := pty.StdinPipe()
	if err != nil {
		_ = pty.Close()
		return zero, err
	}
	stdout, err := pty.StdoutPipe()
	if err != nil {
		_ = pty.Close()
		return zero, err
	}

	pumpCtx, stopPump := context.WithCancel(ctx)
	var wg sync.WaitGroup
	pumpErr := make(chan error, 1)
	wg.Go(func() {
		err := pumpOutput(pumpCtx, stdout, a, &readyLine{})
		if err != nil && pumpCtx.Err() == nil {
			cancel() // a failed prompt stream fails the whole attempt
		}
		pumpErr <- err
	})
	wg.Go(func() { pumpInput(pumpCtx, stdin, a) })

	result, openErr := open(ctx)
	stopPump()
	_ = pty.Close()
	wg.Wait()
	if err := <-pumpErr; openErr == nil && err != nil && !errors.Is(err, ErrCancelled) {
		openErr = err
	}
	if openErr != nil {
		return zero, cancelled(ctx, openErr)
	}
	return result, nil
}

// sftpVersion opens the SFTP subsystem on its own channel and returns the
// server's version (SSH_FXP_INIT / SSH_FXP_VERSION,
// draft-ietf-secsh-filexfer-02). The channel is closed before returning.
func sftpVersion(ctx context.Context, c *ssh.Client) (byte, error) {
	s, err := c.NewSession()
	if err != nil {
		return 0, fmt.Errorf("gateway: open sftp channel: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	defer func() { _ = s.Close() }()
	in, err := s.StdinPipe()
	if err != nil {
		return 0, err
	}
	out, err := s.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := s.RequestSubsystem("sftp"); err != nil {
		return 0, fmt.Errorf("gateway: sftp subsystem: %w", err)
	}
	if _, err := in.Write([]byte{0, 0, 0, 5, 1, 0, 0, 0, 3}); err != nil {
		return 0, fmt.Errorf("gateway: sftp init: %w", err)
	}
	var hdr [9]byte
	if _, err := io.ReadFull(out, hdr[:]); err != nil {
		return 0, fmt.Errorf("gateway: sftp version: %w", err)
	}
	if hdr[4] != 2 {
		return 0, fmt.Errorf("gateway: sftp: unexpected packet type %d", hdr[4])
	}
	return byte(binary.BigEndian.Uint32(hdr[5:])), nil
}
