package transfer_test

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/local"
	"github.com/bifrost0x/webssh/internal/transfer"
)

// localEnv adds a read-write local source "local:l" on a temporary
// directory to the transfer environment.
func localEnv(t *testing.T) (*env, string) {
	t.Helper()
	base := t.TempDir()
	root, data := filepath.Join(base, "share"), filepath.Join(base, "data")
	for _, d := range []string{root, data} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, local.DefaultMarker), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	src := local.NewSource(local.Definition{ID: "l", Name: "L", Path: root, Marker: local.DefaultMarker, MaxOperations: 4,
		OperationTimeout: 10 * time.Second}, local.Protected{Trees: []string{data}})
	b, err := src.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	e := newEnv(t)
	e.src.add("local:l", e.owner, b)
	return e, root
}

func TestLocalSourceUploadDownloadAndZip(t *testing.T) {
	t.Parallel()
	e, root := localEnv(t)
	upload := func(path string, policy transfer.ConflictPolicy, data string) response {
		pr := e.prepare(transfer.PrepareRequest{SourceID: "local:l", Direction: transfer.Upload, Path: path, Policy: policy})
		return e.do(e.owner, http.MethodPost, pr.URL, strings.NewReader(data), int64(len(data)))
	}
	if r := upload("/up.txt", "", "first"); r.Code != 200 {
		t.Fatalf("upload: %d %s", r.Code, r.Body.String())
	}
	if r := upload("/up.txt", "", "second"); r.Code != 409 || failureBody(t, r)["error_code"] != "CONFLICT" {
		t.Fatalf("conflict: %d %s", r.Code, r.Body.String())
	}
	if r := upload("/up.txt", transfer.ConflictReplace, "second"); r.Code != 200 {
		t.Fatalf("replace: %d %s", r.Code, r.Body.String())
	}
	if got, _ := os.ReadFile(filepath.Join(root, "up.txt")); string(got) != "second" {
		t.Fatalf("content %q", got)
	}
	pr := e.prepare(transfer.PrepareRequest{SourceID: "local:l", Direction: transfer.Download, Path: "/up.txt"})
	if r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0); r.Code != 200 || r.Body.String() != "second" {
		t.Fatalf("download: %d %q", r.Code, r.Body.String())
	}
	if err := os.MkdirAll(filepath.Join(root, "dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dir", "sub", "f"), []byte("12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	pr = e.prepare(transfer.PrepareRequest{SourceID: "local:l", Direction: transfer.Download, Path: "/dir", Archive: true})
	r := e.do(e.owner, http.MethodGet, pr.URL, nil, 0)
	if r.Code != 200 || r.aborted {
		t.Fatalf("zip: %d", r.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(r.Body.Bytes()), int64(r.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
		if f.Name == "dir/sub/f" {
			rc, _ := f.Open()
			data, _ := io.ReadAll(rc)
			rc.Close()
			if string(data) != "12345" {
				t.Fatalf("member %q", data)
			}
		}
	}
	if strings.Join(names, ",") != "dir/sub/,dir/sub/f" {
		t.Fatalf("members %v", names)
	}
	e.idle()
}

func TestLocalSourceCopyBothWays(t *testing.T) {
	t.Parallel()
	e, root := localEnv(t)
	e.a.PutFile("/remote/report.txt", []byte("remote report"))
	id, err := e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "sftp-session:a", SourcePath: "/remote",
		DestID: "local:l", DestPath: "/in", RequestID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.ev.wait(t, id); ev.State != transfer.Completed {
		t.Fatalf("to local: %+v", ev)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "in", "report.txt")); string(got) != "remote report" {
		t.Fatalf("copied %q", got)
	}
	id, err = e.m.Copy(t.Context(), e.caller(), transfer.CopyRequest{SourceID: "local:l", SourcePath: "/in",
		DestID: "smb-quick:b", DestPath: "/back", RequestID: "r2"})
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.ev.wait(t, id); ev.State != transfer.Completed {
		t.Fatalf("from local: %+v", ev)
	}
	if got, _ := e.b.File("/back/report.txt"); string(got) != "remote report" {
		t.Fatalf("copied back %q", got)
	}
	e.idle()
}

// A source that ends during a transfer (its mount went away, its SSH
// connection dropped) is no longer described when the transfer is
// audited. The record keeps the kind and target seen at preparation
// instead of falling back to an empty SFTP target.
func TestAuditKeepsTheTargetOfAnEndedSource(t *testing.T) {
	t.Parallel()
	var open atomic.Bool
	open.Store(true)
	e := newEnv(t, func(o *transfer.Options) {
		o.Describe = func(int64, string, string) (files.Descriptor, bool) {
			if !open.Load() {
				return files.Descriptor{}, false
			}
			return files.Descriptor{Kind: files.KindLocal, Target: "local:l"}, true
		}
	})
	pr := e.prepare(transfer.PrepareRequest{SourceID: "sftp-session:a", Direction: transfer.Upload, Path: "/gone.txt"})
	open.Store(false)
	e.do(e.owner, http.MethodPost, pr.URL, strings.NewReader("x"), 1)
	e.audit.mu.Lock()
	defer e.audit.mu.Unlock()
	if len(e.audit.events) == 0 {
		t.Fatal("no audit record")
	}
	got := fmt.Sprint(e.audit.events[len(e.audit.events)-1])
	if !strings.Contains(got, "source_kind local") || !strings.Contains(got, "share l") {
		t.Fatalf("audit %s", got)
	}
}
