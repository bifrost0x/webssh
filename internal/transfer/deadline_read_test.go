package transfer_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// edgeReadTimeout stands in for the read deadline the HTTP edge sets on
// every request. net/http reads the connection in the background while a
// handler runs; when that read hits the deadline, it cancels the request.
const edgeReadTimeout = 150 * time.Millisecond

// smallBuffers keeps the kernel from absorbing a whole answer on
// loopback, so the server writes only as fast as the client reads.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(16 << 10)
	}
	return c, err
}

func serveWithEdgeReadDeadline(t *testing.T, e *env) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(edgeReadTimeout)); err != nil {
			t.Errorf("set read deadline: %v", err)
		}
		if err := rc.SetWriteDeadline(time.Now().Add(edgeWriteTimeout)); err != nil {
			t.Errorf("set write deadline: %v", err)
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/root")
		e.mux.ServeHTTP(w, r.WithContext(principal.With(r.Context(), e.owner)))
	}))
	srv.Listener = smallBuffers{srv.Listener}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// slowClient reads answers over a connection with a small receive buffer.
func slowClient() *http.Client {
	d := &net.Dialer{}
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(16 << 10)
		}
		return c, err
	}}}
}

// readSlowly reads body in 16 KiB pieces with a pause after each; with
// stall set it stops reading after the first piece for that long.
func readSlowly(body io.Reader, pause, stall time.Duration) ([]byte, error) {
	var got bytes.Buffer
	buf := make([]byte, 16<<10)
	for {
		n, err := io.ReadFull(body, buf)
		got.Write(buf[:n])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return got.Bytes(), nil
		}
		if err != nil {
			return got.Bytes(), err
		}
		if stall > 0 {
			time.Sleep(stall)
			stall = 0
		}
		time.Sleep(pause)
	}
}

func slowDownload(t *testing.T, srv *httptest.Server, url string, pause, stall time.Duration) ([]byte, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := slowClient().Do(req)
	if err != nil {
		t.Fatalf("download: no answer: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download: %d", resp.StatusCode)
	}
	return readSlowly(resp.Body, pause, stall)
}

// A download that a client reads steadily for much longer than the edge's
// read deadline runs to the end, a file and a folder archive alike.
func TestLongDownloadOutlastsTheReadDeadline(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *transfer.Options) { o.IdleTimeout = 5 * time.Second; o.Limits = transfer.DefaultLimits })
	srv := serveWithEdgeReadDeadline(t, e)
	data := make([]byte, 256<<10)
	_, _ = rand.Read(data) // a folder archive must not compress it away
	e.b.PutFile("/big.bin", data)
	e.b.PutFile("/dir/big.bin", data)

	file := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Download, Path: "/big.bin"})
	got, err := slowDownload(t, srv, file.URL, 5*time.Millisecond, 0)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("download ended after %d of %d bytes: %v", len(got), len(data), err)
	}
	folder := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Download, Path: "/dir", Archive: true})
	if got, err := slowDownload(t, srv, folder.URL, 5*time.Millisecond, 0); err != nil || len(got) < len(data) {
		t.Fatalf("folder download ended after %d bytes: %v", len(got), err)
	}
	e.idle()
}

// A client that stops reading still loses the download after the idle
// timeout.
func TestStalledDownloadIsCut(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *transfer.Options) { o.IdleTimeout = 300 * time.Millisecond })
	srv := serveWithEdgeReadDeadline(t, e)
	data := bytes.Repeat([]byte("0123456789abcdef"), 64<<10)
	e.b.PutFile("/big.bin", data)
	file := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Download, Path: "/big.bin"})
	got, _ := slowDownload(t, srv, file.URL, 0, time.Second)
	if len(got) >= len(data) {
		t.Fatal("a stalled client got the whole download")
	}
	e.idle()
}
