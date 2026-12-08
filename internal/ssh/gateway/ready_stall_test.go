package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// The server accepts the login and answers keepalives but never confirms a
// channel, or confirms it and never answers a request. The connection
// attempt must still end with its context, or its session slot stays taken.
func TestSetupEndsWithItsContextOnAStalledServer(t *testing.T) {
	for _, accept := range []bool{false, true} {
		for _, files := range []bool{false, true} {
			name := map[bool]string{false: "open", true: "request"}[accept] + map[bool]string{false: "/terminal", true: "/files"}[files]
			t.Run(name, func(t *testing.T) {
				_, priv, _ := ed25519.GenerateKey(rand.Reader)
				signer, _ := ssh.NewSignerFromKey(priv)
				cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
				cfg.AddHostKey(signer)
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				srv := make(chan net.Conn, 1)
				go func() {
					c, err := l.Accept()
					if err != nil {
						return
					}
					srv <- c
					_, chans, reqs, err := ssh.NewServerConn(c, cfg)
					if err != nil {
						return
					}
					go func() {
						for r := range reqs {
							_ = r.Reply(true, nil)
						}
					}()
					for nc := range chans {
						if accept {
							_, rq, _ := nc.Accept()
							go func() {
								for range rq {
								}
							}()
						}
					}
				}()
				r := &Registry{}
				b := newBrowser()
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				a, actx, end, err := r.Begin(ctx, b.owner, "req-1", b.ev, true)
				if err != nil {
					t.Fatal(err)
				}
				v := a.Variant(true)
				if files {
					v = a.FileVariant()
				}
				d := &client.Dialer{Net: openNet{}, HostKeys: pinnedKeys{[]ssh.PublicKey{signer.PublicKey()}}, Keepalive: 200 * time.Millisecond}
				done := make(chan error, 1)
				go func() {
					defer end()
					_, err := d.Dial(actx, client.Target{Owner: 7, Hop: client.Hop{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port,
						User: "me:target", Auth: client.Auth{Password: "x"}}, Variant: v}, nil)
					done <- err
				}()
				select {
				case err := <-done:
					if err == nil {
						t.Error("Dial succeeded on a stalled server")
					}
				case <-time.After(8 * time.Second):
					t.Errorf("Dial still waits 7 s after its context ended; attempts held: %d", r.Pending())
				}
				_ = (<-srv).Close()
				_ = l.Close()
			})
		}
	}
}
