package hostops

import (
	"context"
	"encoding/json/jsontext"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/store/storetest"
)

func routes(n *Notes) map[string]protocol.Route {
	out := map[string]protocol.Route{}
	for _, r := range n.Routes() {
		out[r.Type] = r
	}
	return out
}

func rows(t *testing.T, db *store.DB) int {
	t.Helper()
	var count int
	if err := db.Read(t.Context(), func(tx *store.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM hostops_notes`).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	return count
}

// created is the clock of the tests: a note created now gets the
// revision 1765000000000000.
func created() time.Time { return time.UnixMicro(1_765_000_000_000_000) }

func TestNotepad(t *testing.T) {
	db := storetest.Open(t, Schema())
	n := &Notes{DB: db, now: created}
	r := routes(n)
	alice := protocoltest.NewPeer(t, principal.Principal{UserID: 1, SessionID: "a"})
	bob := protocoltest.NewPeer(t, principal.Principal{UserID: 2, SessionID: "b"})
	get := func(peer *protocoltest.Peer) string {
		t.Helper()
		got, err := protocoltest.Call(t.Context(), r[protocol.TypeNotesGet], peer, nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	if got := get(alice); got != `{"text":"","revision":0}` {
		t.Fatalf("empty notepad: %s", got)
	}
	text := strings.Repeat("ü", protocol.MaxNoteRunes)
	if _, err := protocoltest.Call(t.Context(), r[protocol.TypeNotesSave], alice, protocol.NotesSave{Text: text}); err != nil {
		t.Fatalf("note at the limit: %v", err)
	}
	if got := get(alice); got != `{"text":"`+text+`","revision":1765000000000000}` {
		t.Fatal("note not stored")
	}
	if got := get(bob); got != `{"text":"","revision":0}` {
		t.Fatalf("another user's note: %.40s", got)
	}
	_, err := protocoltest.Call(t.Context(), r[protocol.TypeNotesSave], alice, protocol.NotesSave{Text: text + "x"})
	if err == nil || err.Message != "Notepad content too large (max 100000 characters)" {
		t.Fatalf("note over the limit: %+v", err)
	}
	if _, err := protocoltest.Call(t.Context(), r[protocol.TypeNotesSave], alice, protocol.NotesSave{Text: ""}); err != nil {
		t.Fatal(err)
	}
	if rows(t, db) != 0 {
		t.Fatal("an empty note must not keep a row")
	}
	if _, _, err := n.SaveNote(t.Context(), 1, text+"y", nil); fault.CodeOf(err) != fault.TooLarge {
		t.Fatalf("service bound: %v", err)
	}
	if !r[protocol.TypeNotesSave].Spec.Mutates || r[protocol.TypeNotesSave].Spec.MaxPayload < 6*protocol.MaxNoteRunes {
		t.Fatal("notes.save must re-check the session and admit a full note")
	}
	if _, err := n.Routes()[0].Run(context.Background(), protocoltest.NewPeer(t, principal.Principal{}), nil); fault.CodeOf(err) != fault.AuthenticationNeeded {
		t.Fatalf("no principal: %v", err)
	}
}

func TestNotepadSaveChecksRevision(t *testing.T) {
	db := storetest.Open(t, Schema())
	clock := created()
	n := &Notes{DB: db, now: func() time.Time { return clock }}
	r := routes(n)
	alice := protocoltest.NewPeer(t, principal.Principal{UserID: 1, SessionID: "a"})
	save := func(payload string) (string, *protocol.Error) {
		t.Helper()
		got, err := protocoltest.Call(t.Context(), r[protocol.TypeNotesSave], alice, jsontext.Value(payload))
		return string(got), err
	}
	stored := func() string {
		t.Helper()
		got, err := protocoltest.Call(t.Context(), r[protocol.TypeNotesGet], alice, nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}

	// Two pages read the empty notepad (revision 0). The first save wins,
	// the second is refused and the stored text is unchanged.
	if got, err := save(`{"text":"from A","revision":0}`); err != nil || got != `{"text":"from A","revision":1765000000000000}` {
		t.Fatalf("first save: %s %v", got, err)
	}
	if _, err := save(`{"text":"from B","revision":0}`); err == nil || err.Code != fault.EditConflict {
		t.Fatalf("stale save: %+v", err)
	}
	if got := stored(); got != `{"text":"from A","revision":1765000000000000}` {
		t.Fatalf("after a stale save: %s", got)
	}
	if got, err := save(`{"text":"from A, then B","revision":1765000000000000}`); err != nil || got != `{"text":"from A, then B","revision":1765000000000001}` {
		t.Fatalf("current save: %s %v", got, err)
	}

	// A page loaded before revisions existed saves without one and still
	// replaces the note, whatever its revision.
	if got, err := save(`{"text":"old page"}`); err != nil || got != `{"text":"old page","revision":1765000000000002}` {
		t.Fatalf("save without revision: %s %v", got, err)
	}

	// Clearing is conditional too and removes the row.
	if _, err := save(`{"text":"","revision":1765000000000001}`); err == nil || err.Code != fault.EditConflict {
		t.Fatalf("stale clear: %+v", err)
	}
	if got, err := save(`{"text":"","revision":1765000000000002}`); err != nil || got != `{"text":"","revision":0}` || rows(t, db) != 0 {
		t.Fatalf("clear: %s %v rows %d", got, err, rows(t, db))
	}
	if _, err := save(`{"text":"","revision":0}`); err != nil {
		t.Fatalf("clearing an empty notepad: %v", err)
	}
	if _, err := save(`{"text":"late","revision":1765000000000002}`); err == nil || err.Code != fault.EditConflict {
		t.Fatalf("save against a cleared notepad: %+v", err)
	}

	// The page falls back to saving without a revision when a server
	// refuses the member as unknown; that refusal is this one.
	if _, err := save(`{"text":"x","unknown":1}`); err == nil || err.Code != fault.InvalidRequest || err.Message != "invalid payload" {
		t.Fatalf("unknown member: %+v", err)
	}
}

// A page that still holds a revision from before a clear must not match
// the note typed after it, however many saves follow.
func TestNotepadRevisionsAreNotReusedAfterClear(t *testing.T) {
	db := storetest.Open(t, Schema())
	n := &Notes{DB: db}
	ctx := t.Context()
	_, first, err := n.SaveNote(ctx, 1, "first", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Page A keeps revision first; page B clears the note and types anew.
	if _, cleared, err := n.SaveNote(ctx, 1, "", &first); err != nil || cleared != 0 {
		t.Fatalf("clear: %d %v", cleared, err)
	}
	var base int64
	for i, text := range []string{"B", "B new", "B newer"} {
		_, revision, err := n.SaveNote(ctx, 1, text, &base)
		if err != nil {
			t.Fatalf("save %d of B: %v", i, err)
		}
		if revision == first {
			t.Fatalf("revision %d of the cleared note is given out again", first)
		}
		base = revision
	}
	if _, _, err := n.SaveNote(ctx, 1, "A stale edit", &first); fault.CodeOf(err) != fault.EditConflict {
		t.Fatalf("stale save after clear and retype: %v", err)
	}
	if got, revision, _ := n.Note(ctx, 1); got != "B newer" || revision != base {
		t.Fatalf("stored %q at %d, want B's text at %d", got, revision, base)
	}
}

func TestNotepadImportedAtRevisionZero(t *testing.T) {
	db := storetest.Open(t, Schema())
	n := &Notes{DB: db}
	if err := db.Write(t.Context(), func(tx *store.Tx) error {
		return ImportNote(t.Context(), tx, 1, "", "legacy pad", 0)
	}); err != nil {
		t.Fatal(err)
	}
	stale := int64(1)
	if _, _, err := n.SaveNote(t.Context(), 1, "edited", &stale); fault.CodeOf(err) != fault.EditConflict {
		t.Fatalf("stale save of an imported note: %v", err)
	}
	current := int64(0)
	if text, revision, err := n.SaveNote(t.Context(), 1, "edited", &current); err != nil || text != "edited" || revision != 1 {
		t.Fatalf("save of an imported note: %q %d %v", text, revision, err)
	}
}

func TestNoteRevisionsAndImport(t *testing.T) {
	db := storetest.Open(t, Schema())
	n := &Notes{DB: db}
	if err := db.Write(t.Context(), func(tx *store.Tx) error {
		if err := ImportNote(t.Context(), tx, 1, "", "legacy pad", 0); err != nil {
			return err
		}
		if err := ImportNote(t.Context(), tx, 1, "profile-1", "host note", 7); err != nil {
			return err
		}
		return ImportNote(t.Context(), tx, 2, "", "", 0) // an empty notepad creates no row
	}); err != nil {
		t.Fatal(err)
	}
	if got, revision, _ := n.Note(t.Context(), 1); got != "legacy pad" || revision != 0 {
		t.Fatalf("imported notepad: %q", got)
	}
	if _, _, err := n.SaveNote(t.Context(), 1, "edited", nil); err != nil {
		t.Fatal(err)
	}
	var revision int64
	var hostNote string
	if err := db.Read(t.Context(), func(tx *store.Tx) error {
		if err := tx.QueryRowContext(t.Context(), `SELECT revision FROM hostops_notes WHERE user_id = 1 AND profile_id IS NULL`).Scan(&revision); err != nil {
			return err
		}
		return tx.QueryRowContext(t.Context(), `SELECT body FROM hostops_notes WHERE profile_id = 'profile-1'`).Scan(&hostNote)
	}); err != nil {
		t.Fatal(err)
	}
	if revision != 1 || hostNote != "host note" || rows(t, db) != 2 {
		t.Fatalf("revision %d, host note %q, rows %d", revision, hostNote, rows(t, db))
	}
	err := db.Write(t.Context(), func(tx *store.Tx) error { return ImportNote(t.Context(), tx, 1, "", "second", 0) })
	if err == nil {
		t.Fatal("two notes without host for one user")
	}
}
