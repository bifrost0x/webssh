package automation

import (
	"encoding/json/jsontext"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/realtime/protocol/protocoltest"
)

func permissionRoute(t *testing.T, j *PermissionJobs, typ string) protocol.Route {
	t.Helper()
	for _, r := range j.Routes() {
		if r.Type == typ {
			return r
		}
	}
	t.Fatalf("no route %s", typ)
	return protocol.Route{}
}

func TestPermissionRoutesAnswerWithThePythonTexts(t *testing.T) {
	t.Parallel()
	e := newPermEnv(t)
	peer := protocoltest.NewPeer(t, e.c.P)
	// The jobs belong to the connection that prepared them; peer ids
	// come from a counter shared by every test.
	e.c.Peer = peer.ID()
	run := func(typ, payload string) (any, error) {
		return permissionRoute(t, e.j, typ).Run(t.Context(), peer, jsontext.Value(payload))
	}
	out, err := run(protocol.TypePermissionsGet, `{"source_id":"sftp-session:s1","request_id":"r1","path":"/work/a.txt"}`)
	if err != nil || jsonMember(out.(jsontext.Value), "mode") != "600" {
		t.Fatalf("get: %v %v", out, err)
	}
	_, err = run(protocol.TypePermissionsSet, `{"source_id":"sftp-session:s1","request_id":"r1","path":"/work/a.txt","mode":"640","expected_metadata":"x"}`)
	if fe, ok := fault.From(err); !ok || fe.Code != fault.MetadataChanged || fe.Message != "The file metadata changed. Reopen the permissions dialog." {
		t.Fatalf("set with a forged token: %v", err)
	}
	_, err = run(protocol.TypePermissionsJobPrepare, `{"source_id":"sftp-session:s1","request_id":"","paths":["/work"],"file_mode":"640","directory_mode":"750"}`)
	wantCode(t, err, fault.InvalidRequest)
	_, err = run(protocol.TypePermissionsJobPrepare, `{"source_id":"sftp-session:s1","request_id":"r2","paths":["/work"],"recursive":"yes","file_mode":"640","directory_mode":"750"}`)
	wantCode(t, err, fault.InvalidRequest)
	_, err = run(protocol.TypePermissionsJobGet, `{"source_id":"sftp-session:other","request_id":"r3","job_id":"nope"}`)
	if fe, ok := fault.From(err); !ok || fe.Code != fault.SourceUnavailable || fe.Message != "File source unavailable" {
		t.Fatalf("foreign source: %v", err)
	}
	out, err = run(protocol.TypePermissionsJobPrepare, `{"source_id":"sftp-session:s1","request_id":"r4","paths":["/other/f"],"file_mode":"640","directory_mode":"750"}`)
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, jsonMember(out.(jsontext.Value), "job_id"), permReady)
}

// Every permissions.* request is taken from the file request budget before
// it runs; a refused charge stops it.
func TestPermissionRoutesChargeTheFileBudget(t *testing.T) {
	t.Parallel()
	e := newPermEnv(t)
	peer := protocoltest.NewPeer(t, e.c.P)
	var charged []int
	refuse := false
	e.j.o.Charge = func(userID int64, n int) error {
		if userID != e.c.P.UserID {
			t.Errorf("charged user %d", userID)
		}
		charged = append(charged, n)
		if refuse {
			return fault.New(fault.RateLimited, "Too many file requests. Try again in a moment.")
		}
		return nil
	}
	big := `{"source_id":"sftp-session:s1","request_id":"r1","path":"/work/` + strings.Repeat("a", 1000) + `"}`
	for _, typ := range []string{protocol.TypePermissionsGet, protocol.TypePermissionsSet, protocol.TypePermissionsJobPrepare,
		protocol.TypePermissionsJobGet, protocol.TypePermissionsJobApply, protocol.TypePermissionsJobCancel} {
		charged = charged[:0]
		_, _ = permissionRoute(t, e.j, typ).Run(t.Context(), peer, jsontext.Value(`{}`))
		if len(charged) != 1 || charged[0] != 256 {
			t.Fatalf("%s charged %v, want [256]", typ, charged)
		}
	}
	charged = charged[:0]
	_, _ = permissionRoute(t, e.j, protocol.TypePermissionsGet).Run(t.Context(), peer, jsontext.Value(big))
	if len(charged) != 1 || charged[0] != len(big) {
		t.Fatalf("charged %v, want [%d]", charged, len(big))
	}
	refuse = true
	_, err := permissionRoute(t, e.j, protocol.TypePermissionsGet).Run(t.Context(), peer,
		jsontext.Value(`{"source_id":"sftp-session:s1","request_id":"r1","path":"/work/a.txt"}`))
	wantCode(t, err, fault.RateLimited)
}
