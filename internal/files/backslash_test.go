package files_test

import (
	"context"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
)

// A backslash is an ordinary character of a POSIX name. An existing item
// with one can be deleted, renamed, moved and saved; a new name the page
// sends must not contain one (a separator on SMB and Windows).
func TestExistingBackslashNamesCanBeChanged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, files.Options{})
	ctx := context.Background()
	c := caller(alice)
	f.b.PutFile(`/d/del\me`, []byte("x"))
	f.b.PutFile(`/d/re\name`, []byte("x"))
	f.b.PutFile(`/d/mo\ve`, []byte("x"))
	f.b.PutFile(`/d/ed\it`, []byte("old\n"))
	f.b.PutFile("/e/.keep", nil)

	if err := f.svc.Delete(ctx, c, f.id, `/d/del\me`); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := f.svc.Rename(ctx, c, f.id, `/d/re\name`, "/d/rename"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if err := f.svc.Rename(ctx, c, f.id, `/d/mo\ve`, `/e/mo\ve`); err != nil {
		t.Fatalf("move: %v", err)
	}
	doc, err := f.svc.OpenEdit(ctx, c, f.id, `/d/ed\it`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Save(ctx, c, files.SaveRequest{SourceID: f.id, Path: `/d/ed\it`, Content: "new\n", ExpectedRevision: doc.Revision}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got, _ := f.b.File(`/d/ed\it`); string(got) != "new\n" {
		t.Fatalf("saved %q", got)
	}
	if f.b.Has(`/d/del\me`) || !f.b.Has("/d/rename") || !f.b.Has(`/e/mo\ve`) {
		t.Fatal("delete, rename or move did not happen")
	}

	err = f.svc.Rename(ctx, c, f.id, "/d/rename", `/d/new\name`)
	wantCode(t, err, fault.InvalidRequest)
	// The page names the rule instead of an invalid move.
	if fault.DetailsOf(err)["reason"] != "name_backslash" {
		t.Fatalf("rename to a backslash name: %v", err)
	}
	_, err = f.svc.Mkdir(ctx, c, f.id, `/d/new\dir`)
	wantCode(t, err, fault.InvalidRequest)
	_, err = f.svc.CreateFile(ctx, c, f.id, "/d", `new\file`)
	wantCode(t, err, fault.InvalidRequest)
}
