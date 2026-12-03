package platform

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// restrictDir sets mode 0700. Changing the mode needs ownership, so a mount
// that belongs to another identity fails here, and the error carries the
// hint how to fix it.
func restrictDir(dir string) error {
	return os.Chmod(dir, 0o700) // #nosec G302 -- directories need the search bit; 0700 is owner-only
}

// ownershipHint tells how to fix err. A read-only file system is not a
// matter of ownership: outside a container it is mostly a service sandbox
// (the unit's ProtectSystem=strict). Otherwise the hint names the numeric
// identity the process runs as. With --user 99:100 (Unraid) a fresh named
// volume is seeded from the image and belongs to 1000:1000, so the hint
// gives the exact chown to run; a parent without search permission fails
// the same way, so it is named too.
func ownershipHint(err error) string {
	id := RuntimeIdentity()
	if errors.Is(err, syscall.EROFS) {
		return fmt.Sprintf("the file system is read-only for the runtime user %s; under a systemd sandbox add the directory to ReadWritePaths= in a drop-in, in a container mount a writable volume", id)
	}
	return fmt.Sprintf("it must be owned and writable by the runtime user %s, and every directory above it must be searchable by that user, for example: chown -R %s <host directory>", id, id)
}

// RuntimeIdentity returns the effective user and group ID as "uid:gid".
func RuntimeIdentity() string {
	return fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
}

// DescribeDataDir reports the mode of dir and the identity the process runs
// as, for the start-up log.
func DescribeDataDir(dir string) (string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("mode=%04o runtime_user=%s", info.Mode().Perm(), RuntimeIdentity()), nil
}
