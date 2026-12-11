package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/store"
)

const compositePassphrase = "synthetic composite passphrase"

func newCompositeKey(t testing.TB) *ssh.CompositePrivateKey {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func compositePEM(t testing.TB, k *ssh.CompositePrivateKey, passphrase string) []byte {
	t.Helper()
	var (
		b   *pem.Block
		err error
	)
	if passphrase == "" {
		b, err = ssh.MarshalPrivateKey(k, "")
	} else {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(b)
}

// checkCompositeKey checks a parsed ssh-mldsa44-ed25519 key: its type, its
// public key, a signature, and that the stored form loads again.
func checkCompositeKey(t *testing.T, got parsedKey, want ssh.PublicKey) {
	t.Helper()
	if got.keyType != KeyMLDSA44Ed25519 || got.signer.PublicKey().Type() != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("type %s, public key type %s", got.keyType, got.signer.PublicKey().Type())
	}
	if want != nil && !bytes.Equal(got.signer.PublicKey().Marshal(), want.Marshal()) {
		t.Fatal("public key differs")
	}
	data := []byte("session data")
	sig, err := got.signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("signature format %s", sig.Format)
	}
	if err := got.signer.PublicKey().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	signer, keyType, err := signerOf(got.stored)
	if err != nil || keyType != KeyMLDSA44Ed25519 || !bytes.Equal(signer.PublicKey().Marshal(), got.signer.PublicKey().Marshal()) {
		t.Fatalf("stored form: %v, %s", err, keyType)
	}
}

func TestParseCompositeKey(t *testing.T) {
	k := newCompositeKey(t)
	pub, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	plain := compositePEM(t, k, "")
	got, err := parseKey(plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkCompositeKey(t, got, pub)
	if !bytes.Equal(got.stored, plain) {
		t.Error("an unencrypted key must be stored as uploaded")
	}

	protected := compositePEM(t, k, compositePassphrase)
	if _, err := parseKey(protected, nil); !errors.Is(err, errPassphraseMissing) {
		t.Fatalf("without passphrase: %v", err)
	}
	if _, err := parseKey(protected, []byte("wrong passphrase")); !errors.Is(err, errPassphraseWrong) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	got, err = parseKey(protected, []byte(compositePassphrase))
	if err != nil {
		t.Fatal(err)
	}
	checkCompositeKey(t, got, pub)
	if bytes.Contains(got.stored, []byte("bcrypt")) {
		t.Error("the stored form still carries the passphrase protection")
	}
}

// A key written by ssh-keygen of OpenSSH 10.6 or later loads, with and
// without a passphrase. Skipped where ssh-keygen cannot create one.
func TestParseCompositeKeyFromSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen")
	}
	if out, err := exec.Command("ssh", "-Q", "key").Output(); err != nil || !slices.Contains(strings.Fields(string(out)), ssh.KeyAlgoMLDSA44Ed25519) {
		t.Skip("OpenSSH without ssh-mldsa44-ed25519")
	}
	dir := t.TempDir()
	for name, passphrase := range map[string]string{"plain": "", "protected": compositePassphrase} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			cmd := exec.Command(keygen, "-q", "-t", "mldsa44-ed25519", "-a", "16", "-N", passphrase, "-C", "", "-f", path) // #nosec G204 -- fixed arguments
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen: %v: %s", err, out)
			}
			raw, err := os.ReadFile(path) // #nosec G304 -- test directory
			if err != nil {
				t.Fatal(err)
			}
			line, err := os.ReadFile(path + ".pub") // #nosec G304 -- test directory
			if err != nil {
				t.Fatal(err)
			}
			want, _, _, _, err := ssh.ParseAuthorizedKey(line)
			if err != nil {
				t.Fatal(err)
			}
			var pass []byte
			if passphrase != "" {
				pass = []byte(passphrase)
			}
			got, err := parseKey(raw, pass)
			if err != nil {
				t.Fatal(err)
			}
			checkCompositeKey(t, got, want)
			// OpenSSH reads the form WebSSH stores.
			stored := filepath.Join(dir, name+"-stored")
			if err := os.WriteFile(stored, got.stored, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(keygen, "-y", "-f", stored).Output() // #nosec G204 -- fixed arguments
			if err != nil {
				t.Fatalf("ssh-keygen -y: %v", err)
			}
			if fields := strings.Fields(string(out)); len(fields) < 2 || fields[0]+" "+fields[1] != strings.Join(strings.Fields(string(line))[:2], " ") {
				t.Fatalf("ssh-keygen reads another public key: %q", out)
			}
		})
	}
}

func TestUploadCompositeKey(t *testing.T) {
	r := newRig(t, Limits{})
	alice := principaltest.User(1)
	k := newCompositeKey(t)
	s := r.upload(t, alice, "composite", compositePEM(t, k, ""))
	if s.KeyType != KeyMLDSA44Ed25519 || !s.Usable {
		t.Fatalf("summary %+v", s)
	}
	signer, err := r.svc.Signer(context.Background(), alice.UserID, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ssh.NewPublicKey(k.Public())
	if !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		t.Error("signer has another public key")
	}
	var row keyRow
	if err := r.db.Read(context.Background(), func(tx *store.Tx) (err error) {
		row, _, err = getRow(context.Background(), tx, alice.UserID, s.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if row.PublicKey != strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(want)), "\n") || row.Fingerprint != ssh.FingerprintSHA256(want) {
		t.Fatalf("public facts %q %q", row.PublicKey, row.Fingerprint)
	}
	// A replacement must keep the type.
	_, err = r.svc.Replace(as(alice), Replace{ID: s.ID, Content: string(newEd25519PEM(t)), Grant: r.grant(alice, principal.ActionKeyReplace, s.ID)})
	if e, _ := fault.From(err); e == nil || e.Message != "Replacement key must use the same key type (MLDSA44-Ed25519)" {
		t.Fatalf("type change: %v", err)
	}
	next := compositePEM(t, newCompositeKey(t), "")
	if _, err := r.svc.Replace(as(alice), Replace{ID: s.ID, Content: string(next), Grant: r.grant(alice, principal.ActionKeyReplace, s.ID)}); err != nil {
		t.Fatal(err)
	}
}
