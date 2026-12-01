package vault

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

type keyLines struct {
	mu    sync.Mutex
	lines []string
}

func (k *keyLines) add(s string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lines = append(k.lines, s)
}

func (k *keyLines) KeyUpload(user, name string, ok bool, ip string) {
	k.add(fmt.Sprintf("upload %s %s %t %s", user, name, ok, ip))
}

func (k *keyLines) KeyRename(user, old, next, ip string) {
	k.add(fmt.Sprintf("rename %s %s %s %s", user, old, next, ip))
}

func (k *keyLines) KeyReplace(user, key string, ok bool, ip string) {
	k.add(fmt.Sprintf("replace %s %s %t %s", user, key, ok, ip))
}

func (k *keyLines) KeyDelete(user, id, ip string) {
	k.add(fmt.Sprintf("delete %s %s %s", user, id, ip))
}

// Key changes reach the security audit with the key name and the client
// address of the caller, as KEY_UPLOAD/RENAME/REPLACE/DELETE did in 3.3.
func TestKeyChangesAudited(t *testing.T) {
	r := newRig(t, Limits{})
	lines := &keyLines{}
	r.svc.audit = lines
	alice := principaltest.User(1)
	alice.Username, alice.ClientIP = "alice", "192.0.2.7"
	ctx := as(alice)

	s := r.upload(t, alice, "deploy", newEd25519PEM(t))
	if _, err := r.svc.Upload(ctx, Upload{Name: "bad", Content: "not a key", Grant: "x"}); err == nil {
		t.Fatal("invalid key stored")
	}
	// The first half of the step-up exchange is no failed change.
	if _, err := r.svc.Upload(ctx, Upload{Name: "later", Content: string(newEd25519PEM(t))}); err == nil {
		t.Fatal("upload without grant")
	}
	if _, err := r.svc.Rename(ctx, s.ID, "prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Replace(ctx, Replace{ID: s.ID, Content: string(newEd25519PEM(t)), Grant: r.grant(alice, principal.ActionKeyReplace, s.ID)}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.Replace(ctx, Replace{ID: "missing", Content: string(newEd25519PEM(t)), Grant: r.grant(alice, principal.ActionKeyReplace, "missing")}); err == nil {
		t.Fatal("replaced a missing key")
	}
	if err := r.svc.Delete(ctx, s.ID, r.grant(alice, principal.ActionKeyDelete, s.ID)); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"upload alice deploy true 192.0.2.7",
		"upload alice bad false 192.0.2.7",
		"rename alice deploy prod 192.0.2.7",
		"replace alice prod true 192.0.2.7",
		"replace alice missing false 192.0.2.7",
		"delete alice " + s.ID + " 192.0.2.7",
	}
	if !slices.Equal(lines.lines, want) {
		t.Fatalf("audit\n got %q\nwant %q", lines.lines, want)
	}
}

// Without a recorded client address the line says "unknown".
func TestKeyAuditUnknownAddress(t *testing.T) {
	r := newRig(t, Limits{})
	lines := &keyLines{}
	r.svc.audit = lines
	bob := principaltest.User(2)
	bob.Username = "bob"
	r.upload(t, bob, "k", newEd25519PEM(t))
	if !slices.Equal(lines.lines, []string{"upload bob k true unknown"}) {
		t.Fatalf("audit %q", lines.lines)
	}
}
