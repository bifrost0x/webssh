package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bifrost0x/webssh/internal/keyring"
)

const (
	// replacedPrefix names the directories `migrate --replace` keeps in
	// the Go directory (internal/migrate/legacy).
	replacedPrefix = "replaced-"
	// keptMaterialName and keptSecretName hold, beside the data of such a
	// directory, the keys it opens with once a restore has installed
	// others.
	keptMaterialName = "keyring-material"
	keptSecretName   = "secret_key"
)

// keepReplacedKeys runs before a restore that installs other material or
// another SECRET_KEY on an installation without legacy data. The archives
// and databases `migrate --replace` kept hold neither and open only
// with the installation's current keys; without a copy beside them they
// would be lost with the previous keys, which the activation removes. A
// directory that already holds key material of its own is left alone.
//
// Material and SECRET_KEY are kept separately, each the first time it
// changes: a restore that changed only the material left the SECRET_KEY,
// so the current one is still the one paired with the kept material.
func keepReplacedKeys(in *Installation, secretChanges bool) error {
	dirs, err := filepath.Glob(filepath.Join(in.goDir(), replacedPrefix+"*"))
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		material, secret, err := replacedNeeds(dir)
		if err != nil {
			return fmt.Errorf("backup: inspect %s: %w", dir, err)
		}
		if material {
			if err := writePrivate(filepath.Join(dir, keptMaterialName), in.Material); err != nil {
				return fmt.Errorf("backup: keep the material for %s: %w", dir, err)
			}
		}
		if secret && secretChanges {
			if err := writePrivate(filepath.Join(dir, keptSecretName), in.SecretKey); err != nil {
				return fmt.Errorf("backup: keep SECRET_KEY for %s: %w", dir, err)
			}
		}
	}
	return nil
}

// replacedNeeds reports which keys a replaced directory with a Go backup
// or a database lacks. One with material that `migrate --replace` set
// aside (keyring-material-go, keyring-material-logs) needs none.
func replacedNeeds(dir string) (material, secret bool, err error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false, false, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, false, err
	}
	data, kept, keptSecret := false, false, false
	for _, e := range entries {
		name := e.Name()
		switch {
		case name == keptMaterialName:
			kept = true
		case strings.HasPrefix(name, keptMaterialName):
			return false, false, nil
		case name == keptSecretName:
			keptSecret = true
		case !e.Type().IsRegular():
		case name == keyring.DatabaseName, strings.HasPrefix(name, "webssh-backup-") && strings.HasSuffix(name, ".tar"):
			data = true
		}
	}
	return data && !kept, data && !keptSecret, nil
}
