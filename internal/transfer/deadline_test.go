package transfer_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// edgeWriteTimeout stands in for the fixed write deadline the HTTP edge
// sets on every request before it is routed.
const edgeWriteTimeout = 150 * time.Millisecond

// serveWithEdgeDeadline serves the transfer routes over a real connection
// whose write deadline expires edgeWriteTimeout after the request starts.
func serveWithEdgeDeadline(t *testing.T, e *env) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(edgeWriteTimeout)); err != nil {
			t.Errorf("set write deadline: %v", err)
		}
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/root")
		e.mux.ServeHTTP(w, r.WithContext(principal.With(r.Context(), e.owner)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// slowBody sends data in pieces, one every gap, so that the upload takes
// longer than the edge's write deadline while every read stays well
// inside the idle timeout.
func slowBody(data []byte, pieces int, gap time.Duration) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		step := (len(data) + pieces - 1) / pieces
		for len(data) > 0 {
			time.Sleep(gap)
			k := min(step, len(data))
			if _, err := pw.Write(data[:k]); err != nil {
				return
			}
			data = data[k:]
		}
		_ = pw.Close()
	}()
	return pr
}

func send(t *testing.T, method, url string, body io.Reader, size int64) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = size
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: no answer: %v", method, url, err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: body: %v", method, url, err)
	}
	return resp.StatusCode, string(got)
}

func TestLongUploadStillAnswers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *transfer.Options) { o.IdleTimeout = 5 * time.Second })
	srv := serveWithEdgeDeadline(t, e)
	data := bytes.Repeat([]byte("0123456789"), 8)
	upload := func(policy transfer.ConflictPolicy) (int, string) {
		pr := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Upload, Path: "/long.bin", Policy: policy})
		return send(t, http.MethodPost, srv.URL+pr.URL, slowBody(data, 8, edgeWriteTimeout/2), int64(len(data)))
	}

	if code, got := upload(""); code != http.StatusOK || got != `{"success":true}` {
		t.Fatalf("upload: %d %q", code, got)
	}
	if got, _ := e.b.File("/long.bin"); !bytes.Equal(got, data) {
		t.Fatalf("content %q", got)
	}
	// The conflict is found only once the whole body has arrived.
	if code, got := upload(""); code != http.StatusConflict || !strings.Contains(got, `"error_code":"CONFLICT"`) {
		t.Fatalf("conflict after a long upload: %d %q", code, got)
	}
	e.idle()
}

func TestSlowSourceStillAnswers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *transfer.Options) { o.IdleTimeout = 5 * time.Second; o.Limits = transfer.DefaultLimits })
	srv := serveWithEdgeDeadline(t, e)
	e.a.PutFile("/empty.txt", nil)
	e.a.PutFile("/gone.txt", []byte("x"))
	e.a.PutFile("/dir/f.txt", []byte("f"))
	e.a.Fail = func(op, p string) error {
		switch {
		case op == "open" && p == "/empty.txt":
			time.Sleep(3 * edgeWriteTimeout)
		case op == "open" && p == "/gone.txt", op == "walk":
			time.Sleep(3 * edgeWriteTimeout)
			return fault.New(fault.FileNotFound, "")
		}
		return nil
	}
	get := func(dir transfer.Direction, p string, folder bool) (int, string) {
		pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-session:a", Direction: dir, Path: p, Archive: folder})
		return send(t, http.MethodGet, srv.URL+pr.URL, nil, 0)
	}

	if code, got := get(transfer.Download, "/empty.txt", false); code != http.StatusOK || got != "" {
		t.Fatalf("empty file after a slow open: %d %q", code, got)
	}
	if code, got := get(transfer.Download, "/gone.txt", false); code != http.StatusNotFound || !strings.Contains(got, `"error_code":"NOT_FOUND"`) {
		t.Fatalf("failed open: %d %q", code, got)
	}
	if code, got := get(transfer.Download, "/dir", true); code != http.StatusNotFound || !strings.Contains(got, `"error_code":"NOT_FOUND"`) {
		t.Fatalf("failed walk: %d %q", code, got)
	}
	e.idle()
}

// Resolving the source can take longer than the edge's write deadline (a
// dial over a jump host or a gateway); the refusal of a source that is
// gone by then still reaches the browser.
func TestSlowResolveStillAnswers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *transfer.Options) { o.IdleTimeout = 5 * time.Second })
	srv := serveWithEdgeDeadline(t, e)
	pr := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Upload, Path: "/late.bin"})
	e.src.mu.Lock()
	e.src.slow = 3 * edgeWriteTimeout
	delete(e.src.backends, "smb-quick:b")
	e.src.mu.Unlock()
	if code, got := send(t, http.MethodPost, srv.URL+pr.URL, strings.NewReader("data"), 4); code != http.StatusNotFound {
		t.Fatalf("upload to a source gone during a slow resolve: %d %q", code, got)
	}
	e.idle()
}

// The same for a download and a folder download.
func TestSlowResolveStillAnswersDownloads(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(o *transfer.Options) { o.IdleTimeout = 5 * time.Second })
	srv := serveWithEdgeDeadline(t, e)
	e.b.PutFile("/late.bin", []byte("x"))
	e.b.PutFile("/dir/f.txt", []byte("f"))
	file := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Download, Path: "/late.bin"})
	folder := e.prepare(transfer.PrepareRequest{SourceID: "smb-quick:b", Direction: transfer.Download, Path: "/dir", Archive: true})
	e.src.mu.Lock()
	e.src.slow = 3 * edgeWriteTimeout
	delete(e.src.backends, "smb-quick:b")
	e.src.mu.Unlock()
	for name, pr := range map[string]transfer.Prepared{"download": file, "folder download": folder} {
		if code, got := send(t, http.MethodGet, srv.URL+pr.URL, nil, 0); code != http.StatusNotFound {
			t.Fatalf("%s from a source gone during a slow resolve: %d %q", name, code, got)
		}
	}
	e.idle()
}
