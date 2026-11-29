package platform

import (
	"os"
	"strings"
	"testing"
)

const (
	testBoot = "3f0e9b6a-1c2d-4e5f-8a9b-0c1d2e3f4a5b\n"
	testID   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestSelfInDocker(t *testing.T) {
	t.Parallel()
	mount := "612 605 0:48 /var/lib/docker/containers/" + testID + "/hostname /etc/hostname rw - ext4 /dev/sda1 rw\n"
	s := selfFrom([]byte(testBoot), []byte(mount), []byte("0::/\n"), []byte("1 (webssh) S 0 1"), 1, true)
	if s.BootID != strings.TrimSpace(testBoot) || s.ContainerID != testID || s.PID != 0 {
		t.Fatalf("docker: %+v", s)
	}
	// Rootless Docker keeps its containers below the user's home.
	mount = "1 2 0:1 /home/u/.local/share/docker/containers/" + testID + "/resolv.conf /etc/resolv.conf rw - ext4 x rw\n"
	if s := selfFrom([]byte(testBoot), []byte(mount), nil, nil, 1, true); s.ContainerID != testID {
		t.Fatalf("rootless docker: %+v", s)
	}
	// cgroup v1 or a host cgroup namespace names the container instead.
	for _, cg := range []string{"12:pids:/docker/" + testID, "0::/system.slice/docker-" + testID + ".scope"} {
		if s := selfFrom([]byte(testBoot), nil, []byte(cg+"\n"), nil, 1, true); s.ContainerID != testID {
			t.Errorf("cgroup %q: %+v", cg, s)
		}
	}
	// A container whose id is not visible is not recognised by pid.
	if s := selfFrom([]byte(testBoot), nil, []byte("0::/\n"), []byte("1 (x) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 77"), 1, true); s.PID != 0 || s.ContainerID != "" {
		t.Fatalf("unknown container: %+v", s)
	}
}

func TestSelfNative(t *testing.T) {
	t.Parallel()
	stat := "4242 (web ssh) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 8 0 123456 0 0"
	s := selfFrom([]byte(testBoot), []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"), []byte("0::/user.slice\n"), []byte(stat), 4242, false)
	if s.PID != 4242 || s.StartTicks != "123456" || s.ContainerID != "" {
		t.Fatalf("native: %+v", s)
	}
	if s := selfFrom([]byte("not-a-boot-id"), nil, nil, nil, 0, false); s.BootID != "" || s.PID != 0 {
		t.Fatalf("garbage: %+v", s)
	}
	if _, err := os.Stat("/proc/self/stat"); err == nil {
		if s := ReadSelf(); s.BootID == "" || (s.PID == 0 && s.ContainerID == "") {
			t.Errorf("ReadSelf on this machine: %+v", s)
		}
	}
}
