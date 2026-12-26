package platform

import (
	"os"
	"syscall"
	"testing"
)

// The flag changes the owner of the process's /proc entries to root. What
// the server reads there about itself has to stay readable.
func TestHideMemoryKeepsOwnProcEntries(t *testing.T) {
	if err := HideMemory(); err != nil {
		t.Fatal(err)
	}
	if v, _, errno := syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0); errno != 0 || v != 0 {
		t.Fatalf("dumpable = %d, %v", v, errno)
	}
	for _, name := range []string{"/proc/self/stat", "/proc/self/mountinfo", "/proc/self/cgroup"} {
		if _, err := os.ReadFile(name); err != nil {
			t.Error(err)
		}
	}
	if _, err := os.Executable(); err != nil {
		t.Error(err)
	}
}
