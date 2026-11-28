package backup

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal"
)

type grantAll struct{}

func (grantAll) Consume(context.Context, principal.Principal, principal.Action, string, string) error {
	return nil
}

// verifiedUpload registers a verified upload of a valid archive with a
// confirmation token, as after the upload check and the prepare step.
func verifiedUpload(t *testing.T, in *Installation, ops *Operations, p principal.Principal) (string, string) {
	t.Helper()
	archive, _, _ := foreignArchive(t, testSecret, "restored", ReasonPurge)
	op, err := ops.Create(KindUploaded, p.UserID, p.SessionID, StatusUploading)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(archive) // #nosec G304 -- a test file
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(op.Archive(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Inspect(t.Context(), in, op.Archive())
	if err != nil {
		t.Fatal(err)
	}
	ops.Update(op.ID, StatusVerified, int64(len(raw)), &s, "")
	token, err := ops.PrepareRestore(op.ID, p.UserID, p.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return op.ID, token
}

// A request that ends before the archive check finishes (the browser
// left the page, a proxy dropped the connection) is not reported as an
// archive that no longer verifies: the upload stays intact and the
// restore can be started again.
func TestRestoreRequestCancelledDuringTheCheck(t *testing.T) {
	t.Parallel()
	in := installation(t, testSecret, "live")
	in.Work = t.TempDir()
	ops, err := NewOperations(t.TempDir(), time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ops.Close() })
	h := &HTTP{Ops: ops, Inst: in, StepUp: grantAll{}, Background: t.Context()}
	mux := http.NewServeMux()
	h.Register(mux)
	p := principal.Principal{UserID: 1, SessionID: "s1", Username: "admin", IsAdmin: true}
	id, token := verifiedUpload(t, in, ops, p)

	send := func(ctx context.Context, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(principal.With(ctx, p), http.MethodPost, path, bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	restore := `{"confirmation_token":"` + token + `","confirmation_phrase":"RESTORE","confirm_destructive_restore":true}`
	for _, c := range []struct{ path, body string }{
		{"/admin/api/backups/" + id + "/restore/prepare", `{"acknowledge_sensitive_restore":true}`},
		{"/admin/api/backups/" + id + "/restore", restore},
	} {
		rec := send(gone, c.path, c.body)
		if rec.Code == http.StatusConflict || strings.Contains(rec.Body.String(), msgNoLongerValid) {
			t.Fatalf("%s: a cancelled request reads as an invalid archive: %d %s", c.path, rec.Code, rec.Body)
		}
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d %s", c.path, rec.Code, rec.Body)
		}
	}
	if op, err := ops.Get(id, p.UserID, p.SessionID); err != nil || op.Status != StatusVerified {
		t.Fatalf("upload after the cancelled request: %+v, %v", op, err)
	}
	// The same confirmation still starts the restore: the check passes
	// and the confirmation is taken (no runner is configured here).
	rec := send(t.Context(), "/admin/api/backups/"+id+"/restore", restore)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "RESTORE_START_FAILED") {
		t.Fatalf("restore after the cancelled request: %d %s", rec.Code, rec.Body)
	}
}
