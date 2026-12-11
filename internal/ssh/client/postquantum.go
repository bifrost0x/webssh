package client

import (
	"bytes"
	"errors"
	"net"
	"regexp"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
)

// Limits of the identification line capture: RFC 4253 allows lines before
// the version line, x/crypto reads at most 255 bytes per line and gives up
// after a few kilobytes.
const (
	maxVersionLine    = 255
	maxVersionPreface = 64 << 10
)

// versionConn records the identification line the server sends before key
// exchange, so a refused key exchange can name the server software. x/crypto
// keeps that line only on a successful handshake. Recording stops at the
// version line or after maxVersionPreface bytes.
type versionConn struct {
	net.Conn
	mu      sync.Mutex
	line    []byte
	seen    int
	version []byte
	done    bool
}

func (c *versionConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, b := range p[:n] {
		if c.done {
			break
		}
		c.seen++
		switch {
		case b == '\n':
			if line := bytes.TrimSuffix(c.line, []byte{'\r'}); bytes.HasPrefix(line, []byte("SSH-")) {
				c.version = bytes.Clone(line)
				c.done = true
			}
			c.line = c.line[:0]
		case len(c.line) < maxVersionLine:
			c.line = append(c.line, b)
		}
		if c.seen >= maxVersionPreface {
			c.done = true
		}
	}
	return n, err
}

// softwareVersion is the software version of the recorded line
// ("OpenSSH_9.6p1" of "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"), or "" when the
// line is missing or the field has characters outside a conservative set.
// The comment after the space is free text and never passed on.
func (c *versionConn) softwareVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := versionLine.FindSubmatch(c.version)
	if m == nil {
		return ""
	}
	return string(m[1])
}

var versionLine = regexp.MustCompile(`^SSH-[0-9.]+-([A-Za-z0-9._+-]{1,64})(?: |$)`)

// postQuantumRefusal turns the failed key exchange of a hop that requires
// the hybrid post-quantum exchange into post_quantum_unavailable. Other
// failures are returned unchanged.
func postQuantumRefusal(err error, role Role, serverVersion string) error {
	ane, ok := errors.AsType[*ssh.AlgorithmNegotiationError](err)
	if !ok || ane.What != "key exchange" {
		return err
	}
	e := fault.Wrap(fault.PostQuantumUnavailable, err, "")
	e.Details = map[string]any{"hop": string(role)}
	if serverVersion != "" {
		e.Details["server_version"] = serverVersion
	}
	return e
}
