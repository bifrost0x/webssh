package hosts

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/store"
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

// The mark has no column: it is stored in legacy_extra, which 3.4.2 keeps
// as it is, so the hosts schema stays at the version of 3.4.2 (2).
func TestRunsWebSSHMarkKeepsTheSchemaOf342(t *testing.T) {
	if n := len(Schema().Migrations); n != 2 {
		t.Fatalf("hosts schema has %d migrations; 3.4.2 refuses a database past version 2", n)
	}
	s := seeded(t, Legacy{})
	ctx := t.Context()
	out, err := s.SaveProfile(ctx, oracleUser, protocol.HostsProfileSave{Name: v(`"Self"`), Host: v(`"self.example"`),
		Username: v(`"u"`), AuthType: v(`"password"`), RunsWebSSH: v(`true`)})
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Trim(field(t, out, "id"), `"`)
	var extra string
	if err := s.DB.Read(ctx, func(tx *store.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT legacy_extra FROM hosts_profiles WHERE user_id = ? AND "id" = ?`,
			oracleUser, `"`+id+`"`).Scan(&extra)
	}); err != nil {
		t.Fatal(err)
	}
	if extra != `{"runs_webssh":true}` {
		t.Fatalf("legacy_extra = %s", extra)
	}
}

// The host exchange does not carry the mark: it describes this
// installation (Profiles wiki, Export host metadata).
func TestRunsWebSSHMarkIsNotExported(t *testing.T) {
	s := seeded(t, Legacy{})
	ctx := t.Context()
	if _, err := s.SaveProfile(ctx, oracleUser, protocol.HostsProfileSave{Name: v(`"Self"`), Host: v(`"self.example"`),
		Username: v(`"u"`), AuthType: v(`"password"`), RunsWebSSH: v(`true`)}); err != nil {
		t.Fatal(err)
	}
	profiles, jumps, err := s.exportRecords(ctx, oracleUser)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range exportProfiles(profiles, jumps) {
		if r.has("runs_webssh") {
			t.Fatalf("exported: %s", r.encode())
		}
	}
}
