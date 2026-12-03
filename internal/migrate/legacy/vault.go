package legacy

import (
	"encoding/base64"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
)

// Automation vault of app/automation_vault.py: a file encrypted with the
// user's own passphrase, so the migration cannot decrypt it. The
// migration keeps the file and verifies its structure (Vault); the user's
// import decrypts it with the passphrase (internal/vault).
const (
	vaultKDF      = "scrypt-131072-8-1"
	vaultSaltSize = 16
)

// Vault is the verified envelope of an automation vault file.
type Vault struct {
	Version    int
	salt       []byte
	nonce      []byte
	ciphertext []byte
}

// Vault reads and checks the vault file of a user. It returns nil when the
// user has none.
func (s *Source) Vault(userID int64) (*Vault, error) {
	name := userDir(userID) + "/automation-vault.json"
	data, err := s.readStoreBytes(name, "automation_vault")
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	doc, err := exactObject(data, "version", "kdf", "salt", "nonce", "ciphertext")
	if err != nil {
		return nil, fmt.Errorf("legacy: %s: %w", name, err)
	}
	v := &Vault{}
	kdf, okKDF := pyString(doc["kdf"])
	if json.Unmarshal(doc["version"], &v.Version) != nil || (v.Version != 1 && v.Version != 2) || !okKDF || kdf != vaultKDF {
		return nil, fmt.Errorf("legacy: %s: unsupported vault version or KDF", name)
	}
	// Lengths as app/automation_vault.py _decode and _derive check them.
	for _, f := range []struct {
		dst      *[]byte
		raw      jsontext.Value
		maxChars int
		want     int
	}{{&v.salt, doc["salt"], 32, vaultSaltSize}, {&v.nonce, doc["nonce"], 32, 12}, {&v.ciphertext, doc["ciphertext"], 900000, -1}} {
		text, ok := pyString(f.raw)
		if !ok || len(text) > f.maxChars {
			return nil, fmt.Errorf("legacy: %s: malformed vault field", name)
		}
		if *f.dst, err = base64.StdEncoding.DecodeString(text); err != nil || (f.want >= 0 && len(*f.dst) != f.want) {
			return nil, fmt.Errorf("legacy: %s: malformed vault field", name)
		}
	}
	return v, nil
}
