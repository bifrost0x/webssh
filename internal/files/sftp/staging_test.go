package sftp

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	pkgsftp "github.com/pkg/sftp"

	"github.com/bifrost0x/webssh/internal/files"
)

// gatedReader yields one chunk, then blocks until release is closed.
type gatedReader struct {
	sent    bool
	release chan struct{}
}

func (r *gatedReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(p, strings.Repeat("x", 4096)), nil
	}
	<-r.release
	return 0, os.ErrClosed
}

func stagingFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, ".webssh-write-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// waitStaging waits until the write's temporary file exists and b has
// registered it. The file appears on the server before the registration,
// and a Close in between would not know the file yet.
func waitStaging(t *testing.T, b *Backend, dir string) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if m := stagingFiles(t, dir); len(m) == 1 && len(b.staging.List()) == 1 {
			return m[0]
		}
	}
	t.Fatal("no staging file")
	return ""
}

// startWrite runs a Write that stalls after its first chunk.
func startWrite(b *Backend, p string) (chan error, *gatedReader) {
	src := &gatedReader{release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := b.Write(context.Background(), p, src, files.WriteOptions{Size: -1})
		done <- err
	}()
	return done, src
}

// Closing the backend while a write runs (a revoked session, a shutdown)
// deletes its temporary file while the channel is still up.
func TestCloseRemovesStagingOfRunningWrite(t *testing.T) {
	b, root := newLocal(t, Options{})
	done, src := startWrite(b, root+"/up.bin")
	waitStaging(t, b, root)
	_ = b.Close()
	close(src.release)
	if err := <-done; err == nil {
		t.Fatal("interrupted write succeeded")
	}
	if left := stagingFiles(t, root); len(left) != 0 {
		t.Fatalf("staging left: %v", left)
	}
	if got := b.Leftovers(); len(got) != 0 {
		t.Fatalf("leftovers %v", got)
	}
}

// A write whose channel is lost cannot delete its temporary file; the
// backend reports it for the next source.
func TestLostChannelReportsStaging(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, cli := net.Pipe()
	server, err := pkgsftp.NewServer(srv, pkgsftp.WithServerWorkingDirectory(root))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve() }()
	b, err := Open(ctx(t), cli, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	done, src := startWrite(b, root+"/up.bin")
	tmp := waitStaging(t, b, root)
	_ = srv.Close()
	<-b.Done()
	close(src.release)
	if err := <-done; err == nil {
		t.Fatal("write on a lost channel succeeded")
	}
	_ = b.Close()
	if got := b.Leftovers(); len(got) != 1 || got[0] != tmp {
		t.Fatalf("leftovers %v, want %s", got, tmp)
	}
}

// stallingConn stops taking writes once stalled, like a server that no
// longer reads, until it is closed.
type stallingConn struct {
	net.Conn
	stalled atomic.Bool
	closed  chan struct{}
	once    sync.Once
}

func (c *stallingConn) Write(p []byte) (int, error) {
	if c.stalled.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *stallingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// Close gives up on the cleanup at its deadline when the server stops
// reading, instead of waiting for the channel watchdog.
func TestCloseCleanupBoundedWhenServerStopsReading(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv, cli := net.Pipe()
	server, err := pkgsftp.NewServer(srv, pkgsftp.WithServerWorkingDirectory(root))
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })
	conn := &stallingConn{Conn: cli, closed: make(chan struct{})}
	b, err := Open(ctx(t), conn, Options{OperationTimeout: 30 * time.Second, MutationTimeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done, src := startWrite(b, root+"/up.bin")
	waitStaging(t, b, root)
	conn.stalled.Store(true)
	start := time.Now()
	_ = b.Close()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("close took %v", took)
	}
	close(src.release)
	if err := <-done; err == nil {
		t.Fatal("interrupted write succeeded")
	}
	if got := b.Leftovers(); len(got) != 1 {
		t.Fatalf("leftovers %v", got)
	}
}

// The cleanup deletes only a regular file: whatever took the name of the
// temporary file in between stays.
func TestCloseKeepsSpecialFileUnderStagingName(t *testing.T) {
	b, root := newLocal(t, Options{})
	done, src := startWrite(b, root+"/up.bin")
	tmp := waitStaging(t, b, root)
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tmp, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	close(src.release)
	<-done
	if fi, err := os.Lstat(tmp); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("fifo under the staging name removed: %v", err)
	}
}
