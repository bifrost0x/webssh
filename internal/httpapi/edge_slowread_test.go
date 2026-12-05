package httpapi

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// A client without a session that reads a large answer slowly, or not at
// all, is cut off at the write deadline of anonymous answers. A server
// whose every place is held by such clients serves a new client once
// their deadlines pass, instead of after the two minutes of a signed-in
// request.
func TestSlowReadersOfAnonymousAnswersAreCutOff(t *testing.T) {
	e := newEdge(t)
	e.h.anonWriteTimeout = 300 * time.Millisecond
	started, failed := make(chan struct{}, 2), make(chan error, 2)
	chunk := make([]byte, 32<<10)
	e.h.Mux().HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		// Far more than the socket buffers hold.
		for range 4096 {
			if _, err := w.Write(chunk); err != nil {
				failed <- err
				return
			}
		}
		failed <- errors.New("the whole answer was written to a client that does not read")
	})
	const slots = 2
	s := limitedServer(t, ConnLimits{Max: slots}, e.h)
	for range slots {
		if _, err := dial(t, s.addr).Write([]byte("GET /login HTTP/1.1\r\nHost: " + s.addr + "\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		<-started
	}
	if err := served(s.addr, "/health"); err != nil {
		t.Fatalf("a new client is not served while slow readers hold every place: %v", err)
	}
	for range slots {
		if err := <-failed; !isTimeout(err) {
			t.Fatalf("a slow reader was not cut off at the write deadline: %v", err)
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Static files and the other answers the edge gives before it looks for
// a session (probes, not found, redirects) have the same write deadline:
// a client that does not read a large static file is cut off.
func TestSlowReadersOfStaticFilesAreCutOff(t *testing.T) {
	const size = 64 << 20 // far more than the socket buffers hold
	files := fstest.MapFS{}
	err := fs.WalkDir(testAssets(t).FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(testAssets(t).FS(), name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	files["fonts/big.woff2"] = &fstest.MapFile{Data: make([]byte, size)}
	assets, err := NewAssets(files)
	if err != nil {
		t.Fatal(err)
	}
	e := newEdge(t, func(o *Options) { o.Assets = assets })
	e.h.anonWriteTimeout = 300 * time.Millisecond
	s := limitedServer(t, ConnLimits{Max: 4}, e.h)
	c := dial(t, s.addr)
	if _, err := c.Write([]byte("GET /static/fonts/big.woff2 HTTP/1.1\r\nHost: " + s.addr + "\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // the client does not read for longer than the deadline
	if err := c.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := io.Copy(io.Discard, c)
	if err != nil || got >= size {
		t.Fatalf("a client that did not read a static file got %d of %d bytes (%v)", got, size, err)
	}
}

// The deadline counts from the first byte of the answer: a sign-in
// callback whose exchange with the identity provider takes longer than
// the deadline still writes its answer.
func TestAnonymousDeadlineStartsWithTheAnswer(t *testing.T) {
	e := newEdge(t)
	e.h.anonWriteTimeout = 200 * time.Millisecond
	e.h.Mux().HandleFunc("GET /auth/github/callback", func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(600 * time.Millisecond) // the exchange with the provider
		_, _ = io.WriteString(w, "signed in")
	})
	srv := limitedServer(t, ConnLimits{Max: 4}, e.h)
	resp, err := http.Get("http://" + srv.addr + "/auth/github/callback")
	if err != nil {
		t.Fatalf("answer after a slow exchange: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), "signed in") {
		t.Fatalf("answer after a slow exchange: %q, %v", body, err)
	}
}

// staticServer serves one large static file over a limited listener.
func staticServer(t *testing.T, size int, timeout time.Duration, rate int64) string {
	t.Helper()
	files := fstest.MapFS{}
	err := fs.WalkDir(testAssets(t).FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(testAssets(t).FS(), name)
		files[name] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	files["fonts/big.woff2"] = &fstest.MapFile{Data: make([]byte, size)}
	assets, err := NewAssets(files)
	if err != nil {
		t.Fatal(err)
	}
	e := newEdge(t, func(o *Options) { o.Assets = assets })
	e.h.anonWriteTimeout, e.h.anonMinRate = timeout, rate
	return limitedServer(t, ConnLimits{Max: 4}, e.h).addr
}

// readAt reads the answer to a request for the large file at about
// perSecond bytes per second and returns how much arrived.
func readAt(t *testing.T, addr string, perSecond int) int64 {
	t.Helper()
	c := dial(t, addr)
	if _, err := c.Write([]byte("GET /static/fonts/big.woff2 HTTP/1.1\r\nHost: " + addr + "\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const chunk = 64 << 10
	buf := make([]byte, chunk)
	var got int64
	start := time.Now()
	for {
		n, err := io.ReadFull(c, buf)
		got += int64(n)
		if err != nil {
			return got
		}
		if ahead := time.Duration(got)*time.Second/time.Duration(perSecond) - time.Since(start); ahead > 0 {
			time.Sleep(ahead)
		}
	}
}

// An answer without a session is not cut off at the deadline while the
// client keeps reading at the minimum rate (a large font over a slow
// link); a client below the rate is cut off.
func TestAnonymousDeadlineFollowsTheReader(t *testing.T) {
	const size = 32 << 20
	addr := staticServer(t, size, 300*time.Millisecond, 4<<20)
	if got := readAt(t, addr, 16<<20); got < size {
		t.Fatalf("a client reading above the rate got %d of %d bytes", got, size)
	}
	if got := readAt(t, addr, 512<<10); got >= size {
		t.Fatal("a client reading below the rate got the whole answer")
	}
}
