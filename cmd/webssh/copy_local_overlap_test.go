package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/local"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/transfer"
)

type localCopySources map[string]files.Backend

func (s localCopySources) Resolve(_ context.Context, _ principal.Principal, id string, _ files.Capability) (files.Backend, func(), error) {
	return s[id], func() {}, nil
}

type finishedOnly chan transfer.Finished

func (finishedOnly) Progress(int64, transfer.Progress)        {}
func (c finishedOnly) Finished(_ int64, ev transfer.Finished) { c <- ev }

type freeQuota struct{}

func (freeQuota) Reserve(context.Context, string, int64, int64) (func(), error) {
	return func() {}, nil
}

// Two local sources may contain each other. A folder copied through them
// into itself, onto itself or onto a folder above it is refused before
// anything is written; every other copy between them still works.
func TestCopyBetweenNestedLocalSources(t *testing.T) {
	for _, c := range []struct {
		name, src, from, dst, to string
		refused                  bool
	}{
		{"into its own subfolder", "srv", "/media/b", "media", "/b/b", true},
		{"into a new subfolder", "srv", "/media/b", "media", "/b/new", true},
		{"onto itself", "srv", "/media/b", "media", "/b", true},
		{"onto a folder above", "media", "/b/b", "srv", "/media/b", true},
		{"a folder that holds the other root", "srv", "/media", "media", "/copy", true},
		{"the same directory twice", "srv", "/media/b", "twin", "/media/b/b", true},
		{"to a sibling", "srv", "/media/b", "media", "/c", false},
		{"out of the inner source", "media", "/b", "srv", "/b", false},
		{"the whole inner source", "media", "/", "srv", "/backup", false},
		{"into the inner source", "srv", "/other", "media", "/other", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			srv, data := filepath.Join(base, "srv"), filepath.Join(base, "data")
			for p, content := range map[string]string{"media/b/a": "original a", "media/b/b/a": "nested a", "other/f": "f"} {
				p = filepath.Join(srv, p)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(data, 0o700); err != nil {
				t.Fatal(err)
			}
			sources := localCopySources{}
			for id, dir := range map[string]string{"srv": srv, "media": filepath.Join(srv, "media"), "twin": srv} {
				b, err := local.NewSource(local.Definition{ID: id, Name: id, Path: dir, MaxOperations: 8, OperationTimeout: 10 * time.Second},
					local.Protected{Trees: []string{data}}).Open(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer b.Close()
				sources[id] = b
			}
			done := make(chan transfer.Finished, 1)
			m := transfer.New(transfer.Options{Sources: sources, Quotas: freeQuota{}, Events: finishedOnly(done), BasePath: "/"})
			defer func() { _ = m.Shutdown(context.Background()) }()
			_, err := m.Copy(t.Context(), files.Caller{P: principaltest.User(7), Peer: 1}, transfer.CopyRequest{SourceID: c.src, SourcePath: c.from,
				DestID: c.dst, DestPath: c.to, RequestID: "r", Policy: transfer.ConflictReplace})
			if err != nil {
				t.Fatal(err)
			}
			ev := <-done
			if refused := ev.Failure != nil && ev.Failure.Reason == transfer.ReasonOverlap; refused != c.refused || !c.refused && ev.State != transfer.Completed {
				t.Fatalf("state %v, failure %+v; want refused %v", ev.State, ev.Failure, c.refused)
			}
			for p, want := range map[string]string{"media/b/a": "original a", "media/b/b/a": "nested a"} {
				if got, _ := os.ReadFile(filepath.Join(srv, p)); string(got) != want {
					t.Errorf("%s holds %q, want %q", p, got, want)
				}
			}
		})
	}
}
