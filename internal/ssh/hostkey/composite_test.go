package hostkey

import (
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

func newCompositeKey(t testing.TB) ssh.PublicKey {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

var compositeAllowed = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoMLDSA44Ed25519}

// A stored ssh-mldsa44-ed25519 line, as OpenSSH 10.6 writes it, is read,
// listed with its fingerprint and verified; the algorithm is offered
// first for that host. No path of this release writes such a line; the
// store is filled directly, as a later release that saves them would.
func TestCompositeLineIsTrusted(t *testing.T) {
	s, db := newStore(t)
	ctx := t.Context()
	key, other := newCompositeKey(t), newCompositeKey(t)
	if err := db.Write(ctx, func(tx *store.Tx) error {
		return writeFile(ctx, tx, ScopeUser, 1, []byte(FormatLine("pq.test", key)+FormatLine("pq.test", newKey(t))), time.Now())
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Known(ctx, 1, "pq.test", 22, key); !ok || err != nil {
		t.Fatalf("trusted composite key: %v, %v", ok, err)
	}
	if ok, err := s.Known(ctx, 1, "pq.test", 22, other); ok || !fault.Is(err, fault.HostKeyChanged) {
		t.Fatalf("other composite key: %v, %v", ok, err)
	}
	got, err := s.Preferred(ctx, 1, "pq.test", 22, compositeAllowed)
	if err != nil || got[0] != ssh.KeyAlgoMLDSA44Ed25519 || got[1] != ssh.KeyAlgoED25519 || len(got) != len(compositeAllowed) {
		t.Fatalf("preferred %v, %v", got, err)
	}
	listed, err := s.List(ctx, 1)
	if err != nil || len(listed) != 2 || listed[0].Algorithm != ssh.KeyAlgoMLDSA44Ed25519 || listed[0].Fingerprint != ssh.FingerprintSHA256(key) {
		t.Fatalf("listed %+v, %v", listed, err)
	}
	// The line type must match the key blob.
	if _, err := Parse([]byte("pq.test ssh-ed25519 " + lineKey(key) + "\n")); err == nil {
		t.Fatal("composite key under the ssh-ed25519 name accepted")
	}
}

// No ssh-mldsa44-ed25519 line is written: the previous release refuses a
// whole known_hosts file that holds one, which would end every connection
// of its owner after a downgrade. So the algorithm is not offered to a
// host without such a trusted key (a host with only a composite key fails
// as before, without a prompt), a composite key is not recorded and not
// added to the global file.
func TestCompositeKeyIsNeverSaved(t *testing.T) {
	s, db := newStore(t)
	ctx := t.Context()
	importRaw(t, db, ScopeUser, 1, FormatLine("ed.test", newKey(t)))
	for _, host := range []string{"new.test", "ed.test"} {
		got, err := s.Preferred(ctx, 1, host, 22, compositeAllowed)
		if err != nil || slices.Contains(got, ssh.KeyAlgoMLDSA44Ed25519) || len(got) != len(compositeAllowed)-1 {
			t.Fatalf("%s: preferred %v, %v", host, got, err)
		}
	}
	key := newCompositeKey(t)
	if err := s.Record(ctx, 1, "new.test", 22, key); !fault.Is(err, fault.HostKeyNotAccepted) {
		t.Fatalf("record: %v", err)
	}
	if listed, err := s.List(ctx, 1); err != nil || len(listed) != 1 {
		t.Fatalf("listed %+v, %v", listed, err)
	}
	for _, entry := range []string{
		"pq.test " + key.Type() + " " + lineKey(key),
		"@revoked pq.test " + key.Type() + " " + lineKey(key),
	} {
		if _, err := s.GlobalAdd(ctx, entry); fault.ReasonOf(err) != "host_key_entry" {
			t.Fatalf("global add %q: %v", entry[:20], err)
		}
	}
	if raw := globalRaw(t, db); raw != nil {
		t.Fatalf("global file written: %q", *raw)
	}
	// Nor through the migration of a Python known_hosts file: paramiko
	// ignored the line, the previous release refused the file, and so does
	// this one, naming the line.
	for _, scope := range []struct {
		scope Scope
		owner int64
	}{{ScopeUser, 2}, {ScopeGlobal, 0}} {
		err := db.Write(ctx, func(tx *store.Tx) error {
			return ImportFile(ctx, tx, scope.scope, scope.owner, []byte(FormatLine("ed.test", newKey(t))+FormatLine("pq.test", key)), time.Now())
		})
		var fe *InvalidFileError
		if !errors.As(err, &fe) || fe.Line != 2 {
			t.Fatalf("%s import: %v", scope.scope, err)
		}
	}
	if raw := globalRaw(t, db); raw != nil {
		t.Fatalf("global file imported: %q", *raw)
	}
}
