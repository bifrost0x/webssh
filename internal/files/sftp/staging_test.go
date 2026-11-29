package sftp

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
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

func waitStaging(t *testing.T, dir string) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if m := stagingFiles(t, dir); len(m) == 1 {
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
	waitStaging(t, root)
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
	tmp := waitStaging(t, root)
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
