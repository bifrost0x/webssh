package platform

import "syscall"

// HideMemory keeps other processes of the same user from reading this
// process: no ptrace, no /proc/<pid>/mem or environ, no core dump. The
// process holds SECRET_KEY and the opened keys and passwords of running
// sessions; without the flag any program of the same user can copy them.
// The kernel resets the flag on exec, so programs started from here are
// not affected.
func HideMemory() error {
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
