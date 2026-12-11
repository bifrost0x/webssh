package hosts

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/store"
)

// The per-host post-quantum requirement: saved as a boolean, kept by a save
// without the field, removed by false, carried to the target of every hop.
func TestRequirePostQuantumSetting(t *testing.T) {
	s := seeded(t, Legacy{})
	ctx := t.Context()
	jump, err := s.SaveJumpHost(ctx, oracleUser, protocol.HostsJumpSave{Name: v(`"j"`), Host: v(`"j.example"`),
		Username: v(`"j"`), AuthType: v(`"password"`)})
	if err != nil {
		t.Fatal(err)
	}
	save := protocol.HostsProfileSave{Name: v(`"PQ"`), Host: v(`"pq.example"`), Username: v(`"u"`),
		AuthType: v(`"password"`), JumpHostID: v(field(t, jump, "id")), LegacyAlgorithms: v(`true`), RequirePostQuantum: v(`true`)}
	out, err := s.SaveProfile(ctx, oracleUser, save)
	if err != nil || !strings.Contains(string(out), `"require_post_quantum":true`) {
		t.Fatalf("saved host without the requirement: %s %v", out, err)
	}
	id := strings.Trim(field(t, out, "id"), `"`)
	tgt, err := s.Resolve(ctx, oracleUser, id)
	if err != nil || !tgt.RequirePostQuantum || !tgt.Hop.Legacy || len(tgt.Jumps) != 1 {
		t.Fatalf("resolved %+v, %v", tgt, err)
	}
	plain := protocol.HostsProfileSave{ID: v(`"` + id + `"`), Name: v(`"PQ"`), Host: v(`"pq.example"`),
		Username: v(`"u"`), AuthType: v(`"password"`)}
	if _, err := s.SaveProfile(ctx, oracleUser, plain); err != nil {
		t.Fatal(err)
	}
	if tgt, _ := s.Resolve(ctx, oracleUser, id); !tgt.RequirePostQuantum {
		t.Fatal("a save without the field dropped the requirement")
	}
	plain.RequirePostQuantum = v(`false`)
	if _, err := s.SaveProfile(ctx, oracleUser, plain); err != nil {
		t.Fatal(err)
	}
	if tgt, _ := s.Resolve(ctx, oracleUser, id); tgt.RequirePostQuantum {
		t.Fatal("false kept the requirement")
	}
	for _, bad := range []string{`"true"`, `1`, `null`, `{}`} {
		save.RequirePostQuantum = v(bad)
		if _, err := s.SaveProfile(ctx, oracleUser, save); code(err) != fault.ValidationError {
			t.Errorf("require_post_quantum %s: %v", bad, err)
		}
	}
	// Hosts without the field (every existing one) do not require it.
	if tgt, err := s.Resolve(ctx, oracleUser, "0296e087-7c43-42d2-acb0-6703e8f44957"); err != nil || tgt.RequirePostQuantum {
		t.Fatalf("existing host: %+v %v", tgt, err)
	}
}

// The requirement has no column: it is stored in legacy_extra, which the
// previous releases keep as it is, so the hosts schema does not move.
func TestRequirePostQuantumKeepsTheSchema(t *testing.T) {
	if n := len(Schema().Migrations); n != 2 {
		t.Fatalf("hosts schema has %d migrations; previous releases refuse a database past version 2", n)
	}
	s := seeded(t, Legacy{})
	ctx := t.Context()
	out, err := s.SaveProfile(ctx, oracleUser, protocol.HostsProfileSave{Name: v(`"PQ"`), Host: v(`"pq.example"`),
		Username: v(`"u"`), AuthType: v(`"password"`), RequirePostQuantum: v(`true`)})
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
	if extra != `{"require_post_quantum":true}` {
		t.Fatalf("legacy_extra = %s", extra)
	}
}
