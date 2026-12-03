package legacy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// OpenBackup opens a Python backup archive file and verifies it with
// OpenBackupReader, as the restore does with the uploaded archive.
func OpenBackup(path string, limits BackupLimits) (*Backup, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, backupError("archive is unreadable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, backupError("archive is not a regular file")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, errors.Join(backupError("archive is unreadable"), err)
	}
	return OpenBackupReader(bytes.NewReader(data), int64(len(data)), limits)
}

// SecretFromFile reads DATA_DIR/secret_key the way entrypoint.sh does with
// "$(cat file)": the content without trailing newlines.
func SecretFromFile(dir string) (string, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("legacy: open data directory: %w", err)
	}
	defer root.Close()
	data, err := readLimited(root, "secret_key", maxFileBytes)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\n"), nil
}

// AddSingleUserStores registers the step of E35.
func AddSingleUserStores(r *Registry) error {
	return r.Add(GroupInventory, func() Step { return &singleUserStores{} })
}

// records counts the records under the store's list key (or of the bare
// array) without decoding them: the items of a list, the members of a
// map.
func (d Document) records(listKey string) int {
	list := d.Raw
	if listKey != "" {
		v, ok := pyjson.Get(d.Raw, listKey)
		if !ok {
			return 0
		}
		list = v
	}
	return pyjson.Len(list)
}
