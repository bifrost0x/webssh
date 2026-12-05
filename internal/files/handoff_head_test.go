package files_test

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
)

// A HEAD request, which the GET pattern also matches, must not use up a
// parked answer; the transfer routes guard against it the same way.
func TestHandoffHeadDoesNotConsume(t *testing.T) {
	t.Parallel()
	f := newFixture(t, files.Options{HandoffInline: 4096})
	f.b.PutFile("/big.txt", bytes.Repeat([]byte("line of text\n"), 1000))
	var open protocol.Route
	for _, r := range f.svc.Routes() {
		if r.Type == protocol.TypeFilesEditOpen {
			open = r
		}
	}
	peer := protocoltest.NewPeer(t, alice)
	raw, perr := protocoltest.Call(context.Background(), open, peer, map[string]any{"source_id": f.id, "request_id": "r1", "path": "/big.txt"})
	if perr != nil {
		t.Fatalf("%+v", perr)
	}
	var parked protocol.FilesEditData
	if err := json.Unmarshal(raw, &parked); err != nil || parked.Handoff == "" {
		t.Fatalf("not parked: %v %+v", err, parked)
	}
	fetch := func(method string) int {
		req := httptest.NewRequestWithContext(principal.With(context.Background(), alice), method, "/api/files/handoff/"+parked.Handoff, nil)
		req.SetPathValue("token", parked.Handoff)
		rec := httptest.NewRecorder()
		f.svc.HandoffHTTP(rec, req)
		return rec.Code
	}
	if code := fetch(http.MethodHead); code != http.StatusNotFound {
		t.Fatalf("HEAD answered %d, want 404", code)
	}
	if code := fetch(http.MethodGet); code != http.StatusOK {
		t.Fatalf("GET after HEAD answered %d; the HEAD used up the parked answer", code)
	}
}
