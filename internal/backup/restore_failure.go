package backup

import (
	"errors"
	"strings"
)

// failedPrefix opens every message of a restore that failed before the
// live state changed.
const failedPrefix = "Restore failed before persistent state changed"

// RestoreCause is implemented by errors that name their cause for the
// administrator with a stable code (the migration's STOP of a Python
// archive). The message holds no secret, but it may name a file or a
// directory, for example of the data directory; the restore status that
// shows it is for administrators only.
type RestoreCause interface {
	RestoreCause() (code, message string)
}

// restoreFailure is the code and the message of the restore journal for
// err: the cause in words, so that the administration shows more than the
// bare failure. Details stay in the server log.
func restoreFailure(err error) (code, message string) {
	var cause RestoreCause
	switch {
	case errors.Is(err, ErrSecretMismatch), errors.Is(err, ErrKeyMismatch):
		return "secret_key_mismatch", failedPrefix + ": the backup was made with another SECRET_KEY, and its secrets " +
			"do not open with the key this installation uses. If SECRET_KEY is set in the environment, set it to the " +
			"backup's key or remove it so that the backup's key is used."
	case errors.As(err, &cause):
		code, msg := cause.RestoreCause()
		if code == "" {
			code = "restore_failed"
		}
		msg = strings.TrimSuffix(strings.TrimSpace(msg), ".")
		if msg == "" {
			return code, failedPrefix + " (" + code + "). The server log names the cause."
		}
		return code, failedPrefix + ": " + msg + " (" + code + "). The server log has the details."
	case errors.Is(err, ErrIncompatible):
		return "backup_incompatible", failedPrefix + ": the backup was made by a newer WebSSH release."
	case errors.Is(err, ErrInvalid):
		return "backup_invalid", failedPrefix + ": the archive is damaged or not a WebSSH backup."
	}
	return "restore_failed", failedPrefix + ". The server log names the cause."
}
