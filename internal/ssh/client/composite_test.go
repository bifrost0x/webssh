package client

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
)

func compositeSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// An ssh-mldsa44-ed25519 user key signs with its own algorithm, with and
// without the legacy setting.
func TestCompositeUserKey(t *testing.T) {
	key := compositeSigner(t)
	var algos []string
	s := startServer(t, &ssh.ServerConfig{
		PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoMLDSA44Ed25519},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(k.Marshal(), key.PublicKey().Marshal()) {
				return nil, errors.New("unknown key")
			}
			algos = append(algos, k.Type())
			return nil, nil
		},
	})
	d, _ := newDialer(trusting(s), keyMap{"k1": key})
	for _, legacy := range []bool{false, true} {
		tgt := target(s, "u", Auth{KeyID: "k1"})
		tgt.Hop.Legacy = legacy
		c, err := d.Dial(t.Context(), tgt, nil)
		if err != nil {
			t.Fatalf("legacy %v: %v", legacy, err)
		}
		_ = c.Close()
	}
	if len(algos) != 2 || algos[0] != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("accepted %v", algos)
	}
}

// A server that offers an ssh-mldsa44-ed25519 host key besides its
// Ed25519 key keeps presenting the Ed25519 key: a host trusted before
// gets no changed-key refusal, and a new host is shown the Ed25519 key.
func TestCompositeHostKeyDoesNotDisplaceTrustedKey(t *testing.T) {
	calls := 0
	ed := clientKey(t)
	s := startServerWithKeys(t, passwordServer("u", "pw", &calls), ed, compositeSigner(t))
	tgt := target(s, "u", Auth{Password: "pw"})

	hk := trusting(s)
	d, _ := newDialer(hk, nil)
	ix := &prompts{accept: true}
	c, err := d.Dial(t.Context(), tgt, ix)
	if err != nil || len(ix.hostKeys) != 0 {
		t.Fatalf("trusted host: %v, %d prompts", err, len(ix.hostKeys))
	}
	_ = c.Close()

	hk = trusting()
	d, _ = newDialer(hk, nil)
	c, err = d.Dial(t.Context(), tgt, ix)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(ix.hostKeys) != 1 || ix.hostKeys[0].KeyType != ssh.KeyAlgoED25519 || !bytes.Equal(hk.keys[joinHostPort(s.host, s.port)].Marshal(), ed.PublicKey().Marshal()) {
		t.Fatalf("new host: %+v", ix.hostKeys)
	}
}

// The dialer verifies a trusted ssh-mldsa44-ed25519 host key like any
// other, also when the server has an Ed25519 key as well, and refuses a
// different composite key as changed. Only the dialer is covered here: the
// host key store never saves such keys (see the hostkey package tests), so
// the trusted key comes from the test's own callback.
func TestCompositeHostKeyDialerVerification(t *testing.T) {
	calls := 0
	composite := compositeSigner(t)
	only := startServerWithKeys(t, passwordServer("u", "pw", &calls), composite)
	both := startServerWithKeys(t, passwordServer("u", "pw", &calls), composite, clientKey(t))
	hk := trusting(only, both)
	d, _ := newDialer(hk, nil)
	for _, s := range []*testServer{only, both} {
		ix := &prompts{}
		c, err := d.Dial(t.Context(), target(s, "u", Auth{Password: "pw"}), ix)
		if err != nil || len(ix.hostKeys) != 0 {
			t.Fatalf("%d: %v, %d prompts", s.port, err, len(ix.hostKeys))
		}
		_ = c.Close()
	}
	hk.keys[joinHostPort(only.host, only.port)] = compositeSigner(t).PublicKey()
	_, err := d.Dial(t.Context(), target(only, "u", Auth{Password: "pw"}), &prompts{accept: true})
	want := map[string]any{"hop": "target", "key_type": ssh.KeyAlgoMLDSA44Ed25519, "fingerprint": ssh.FingerprintSHA256(composite.PublicKey())}
	if _, code := hopOf(t, err); code != fault.HostKeyChanged || fault.DetailsOf(err)["key_type"] != want["key_type"] || fault.DetailsOf(err)["fingerprint"] != want["fingerprint"] {
		t.Fatalf("changed composite key: %v %v", err, fault.DetailsOf(err))
	}
}
