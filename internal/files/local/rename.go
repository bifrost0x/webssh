package local

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// linkat is unix.Linkat; tests replace it to refuse hard links.
var linkat = unix.Linkat

// renameNoReplace renames without ever replacing an existing name.
// Where the file system has no RENAME_NOREPLACE (NFS, sshfs and other
// FUSE file systems), renameFallback takes over.
func renameNoReplace(srcDir *os.File, from string, dstDir *os.File, to string) error {
	err := unix.Renameat2(fd(srcDir), from, fd(dstDir), to, unix.RENAME_NOREPLACE)
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EOPNOTSUPP) {
		return err
	}
	return renameFallback(srcDir, from, dstDir, to)
}

// renameFallback is renameNoReplace without RENAME_NOREPLACE. Anything
// but a directory is linked under the new name (linkat fails on an
// existing name, atomically) and then unlinked under the old one. A
// directory, and an object on a file system without hard links, goes
// through renamePlaceholder.
func renameFallback(srcDir *os.File, from string, dstDir *os.File, to string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(fd(srcDir), from, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if isType(&st, unix.S_IFDIR) {
		return renamePlaceholder(srcDir, from, dstDir, to)
	}
	err := linkat(fd(srcDir), from, fd(dstDir), to, 0)
	switch {
	// EACCES: a mandatory access control profile (AppArmor without the
	// link permission "l") refuses the hard link but allows the create
	// and rename of the placeholder; a plain lack of write access fails
	// there the same way.
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES), errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOSYS),
		errors.Is(err, unix.EMLINK):
		return renamePlaceholder(srcDir, from, dstDir, to)
	case err != nil:
		return err
	}
	// Only the object now under both names loses its old one.
	var moved, still unix.Stat_t
	if err := unix.Fstatat(fd(dstDir), to, &moved, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if err := unix.Fstatat(fd(srcDir), from, &still, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameObject(&still, &moved) {
		return err
	}
	if err := unix.Unlinkat(fd(srcDir), from, 0); err != nil {
		_ = unix.Unlinkat(fd(dstDir), to, 0)
		return err
	}
	return nil
}

// renamePlaceholder takes the new name exclusively with an empty
// placeholder of the same type (mkdir or O_EXCL), which the rename then
// replaces: an existing name fails at the placeholder. A directory
// placeholder another process filled in the meantime makes the rename
// fail (ENOTEMPTY). A file placeholder another process writes to between
// the last check and the rename is replaced; only file systems without
// hard links get here with a file.
func renamePlaceholder(srcDir *os.File, from string, dstDir *os.File, to string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(fd(srcDir), from, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	dir := isType(&st, unix.S_IFDIR)
	var placeholder unix.Stat_t
	if dir {
		if err := unix.Mkdirat(fd(dstDir), to, 0o700); err != nil {
			return err
		}
		if err := unix.Fstatat(fd(dstDir), to, &placeholder, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
	} else {
		n, err := unix.Openat(fd(dstDir), to, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err != nil {
			return err
		}
		err = unix.Fstat(n, &placeholder)
		_ = unix.Close(n)
		if err != nil {
			return err
		}
	}
	// The placeholder must still be the empty object just created.
	var now unix.Stat_t
	if err := unix.Fstatat(fd(dstDir), to, &now, unix.AT_SYMLINK_NOFOLLOW); err != nil || !sameObject(&now, &placeholder) ||
		!dir && now.Size != 0 {
		return unix.EEXIST
	}
	if err := unix.Renameat(fd(srcDir), from, fd(dstDir), to); err != nil {
		flag := 0
		if dir {
			flag = unix.AT_REMOVEDIR
		}
		if unix.Fstatat(fd(dstDir), to, &now, unix.AT_SYMLINK_NOFOLLOW) == nil && sameObject(&now, &placeholder) &&
			(dir || now.Size == 0) {
			_ = unix.Unlinkat(fd(dstDir), to, flag)
		}
		if errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EISDIR) {
			return unix.EEXIST
		}
		return err
	}
	return nil
}
