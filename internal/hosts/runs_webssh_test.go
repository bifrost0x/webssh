package hosts

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
)

// The mark "runs WebSSH" of a saved host: stored as a boolean, kept by a
// save without the field, removed by false.
func TestRunsWebSSHMark(t *testing.T) {
	s := seeded(t, Legacy{})
	ctx := t.Context()
	save := protocol.HostsProfileSave{Name: v(`"Self"`), Host: v(`"self.example"`), Username: v(`"u"`),
		AuthType: v(`"password"`), RunsWebSSH: v(`true`)}
	out, err := s.SaveProfile(ctx, oracleUser, save)
	if err != nil || !strings.Contains(string(out), `"runs_webssh":true`) {
		t.Fatalf("saved host without the mark: %s %v", out, err)
	}
	id := field(t, out, "id")
	out, err = s.SaveProfile(ctx, oracleUser, protocol.HostsProfileSave{ID: v(id), Name: v(`"Self"`), Host: v(`"self.example"`),
		Username: v(`"u"`), AuthType: v(`"password"`)})
	if err != nil || !strings.Contains(string(out), `"runs_webssh":true`) {
		t.Fatalf("a save without the field dropped the mark: %s %v", out, err)
	}
	out, err = s.SaveProfile(ctx, oracleUser, protocol.HostsProfileSave{ID: v(id), Name: v(`"Self"`), Host: v(`"self.example"`),
		Username: v(`"u"`), AuthType: v(`"password"`), RunsWebSSH: v(`false`)})
	if err != nil || strings.Contains(string(out), `"runs_webssh":true`) {
		t.Fatalf("false kept the mark: %s %v", out, err)
	}
	for _, bad := range []string{`"true"`, `1`, `[]`} {
		save.RunsWebSSH = v(bad)
		if _, err := s.SaveProfile(ctx, oracleUser, save); code(err) != fault.ValidationError {
			t.Errorf("runs_webssh %s: %v", bad, err)
		}
	}
}
