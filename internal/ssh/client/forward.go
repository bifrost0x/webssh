package client

import (
	"context"
	"io"
	"net"
	"net/netip"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
)

// maxForwards bounds the forwarded connections of one SSH connection. One
// counts from its opening until the server has answered its close, which a
// hostile server may never do.
const maxForwards = 16

// DialListener connects to a port in the target's own network through a
// direct-tcpip channel, as the target itself would. It is meant for a
// listener found on the target: the connection leaves from there, so the
// caller decides which address is allowed. A server that refuses
// forwarding answers fault.JumpForwardingRefused. Closing the connection
// ends its reads and writes at once, whatever the server does.
func (c *Conn) DialListener(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	c.execMu.Lock()
	if c.forwards >= maxForwards {
		c.execMu.Unlock()
		return nil, fault.New(fault.Busy, "Too many connections through this host are open.")
	}
	c.forwards++
	c.execMu.Unlock()
	release := func() {
		c.execMu.Lock()
		c.forwards--
		c.execMu.Unlock()
	}
	type answer struct {
		conn net.Conn
		err  error
	}
	got := make(chan answer)
	// x/crypto/ssh waits for the answer to a channel open without a
	// context. The goroutine ends with the answer or with the connection.
	go func() {
		channel, requests, err := c.client.OpenChannel("direct-tcpip", ssh.Marshal(directTCPIP{
			Host: addr.Addr().String(), Port: uint32(addr.Port()), Origin: "0.0.0.0"}))
		var conn net.Conn
		if err != nil {
			release()
		} else {
			conn = detach(channel)
			// The requests end with the channel itself, not with its data.
			go func() {
				ssh.DiscardRequests(requests)
				release()
			}()
		}
		select {
		case got <- answer{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()
	select {
	case a := <-got:
		if a.err != nil {
			return nil, fail(ctx, RoleTarget, false, forwardingRefused(a.err))
		}
		return a.conn, nil
	case <-ctx.Done():
		return nil, fail(ctx, RoleTarget, false, ctx.Err())
	}
}

// directTCPIP asks for a forwarded connection (RFC 4254, 7.2).
type directTCPIP struct {
	Host       string
	Port       uint32
	Origin     string
	OriginPort uint32
}

// detach puts a local pipe before a forwarded channel. Closing a channel
// only asks the server to close it, and a blocked read waits for the
// answer; the pipe ends at once.
func detach(channel io.ReadWriteCloser) net.Conn {
	near, far := net.Pipe()
	go func() {
		_, _ = io.Copy(far, channel)
		_ = far.Close()
	}()
	go func() {
		_, _ = io.Copy(channel, far)
		_ = channel.Close()
	}()
	return near
}
