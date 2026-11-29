package hosts

import (
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// stampOf saves req and returns the id and updated_at of the stored host.
func stampOf(t *testing.T, s *Service, req protocol.HostsProfileSave) (string, string) {
	t.Helper()
	saved, err := s.SaveProfile(t.Context(), oracleUser, req)
	if err != nil {
		t.Fatal(err)
	}
	r, err := parseRecord(saved)
	if err != nil {
		t.Fatal(err)
	}
	return r.text("id"), r.text("updated_at")
}

func storedPort(t *testing.T, s *Service, id string) string {
	t.Helper()
	profiles, err := s.Profiles(t.Context(), oracleUser)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		r, err := parseRecord(p)
		if err != nil {
			t.Fatal(err)
		}
		if r.text("id") == id {
			port, _ := r.get("port")
			return string(port)
		}
	}
	t.Fatalf("host %s not stored", id)
	return ""
}

// Two windows edit the same host: the second save, made from the copy
// both loaded, is refused instead of undoing the first one.
func TestStaleProfileSaveIsRefused(t *testing.T) {
	s := seeded(t, Legacy{})
	clock := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { clock = clock.Add(time.Second); return clock }

	id, loaded := stampOf(t, s, newHost("Two windows"))

	first := newHost("Two windows")
	first.ID, first.Port, first.ExpectedUpdatedAt = jsonString(id), v(`2201`), jsonString(loaded)
	_, current := stampOf(t, s, first)
	if current == loaded {
		t.Fatal("updated_at did not change")
	}

	second := newHost("Two windows")
	second.ID, second.Port, second.ExpectedUpdatedAt = jsonString(id), v(`22`), jsonString(loaded)
	_, err := s.SaveProfile(t.Context(), oracleUser, second)
	if code(err) != fault.PreconditionFailed {
		t.Fatalf("stale save: %v, want precondition_failed", err)
	}
	if fe, _ := fault.From(err); !strings.Contains(fe.Message, "another window") {
		t.Errorf("message %q does not explain the conflict", fe.Message)
	}
	if got := storedPort(t, s, id); got != "2201" {
		t.Errorf("port %s after the refused save, want 2201", got)
	}

	// Overwriting on purpose: the save names the current version.
	second.ExpectedUpdatedAt = jsonString(current)
	if _, err := s.SaveProfile(t.Context(), oracleUser, second); err != nil {
		t.Fatalf("save with the current version: %v", err)
	}
	if got := storedPort(t, s, id); got != "22" {
		t.Errorf("port %s after the overwrite, want 22", got)
	}
}

// A save without the member (an older page, the host import) keeps the
// behaviour of earlier releases, and the member is never stored.
func TestProfileSaveWithoutExpectedStamp(t *testing.T) {
	s := seeded(t, Legacy{})
	clock := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { clock = clock.Add(time.Second); return clock }

	id, _ := stampOf(t, s, newHost("Older page"))
	edit := newHost("Older page")
	edit.ID, edit.Port = jsonString(id), v(`2202`)
	stampOf(t, s, edit)
	edit.Port, edit.ExpectedUpdatedAt = v(`2203`), v(`null`)
	saved, err := s.SaveProfile(t.Context(), oracleUser, edit)
	if err != nil {
		t.Fatalf("save with null: %v", err)
	}
	if strings.Contains(string(saved), "expected_updated_at") {
		t.Errorf("expected_updated_at stored: %s", saved)
	}

	edit.ExpectedUpdatedAt = v(`1`)
	if _, err := s.SaveProfile(t.Context(), oracleUser, edit); code(err) != fault.ValidationError {
		t.Errorf("number: %v, want validation_error", err)
	}
}
