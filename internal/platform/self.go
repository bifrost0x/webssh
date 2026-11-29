package platform

import (
	"bytes"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Self identifies the running WebSSH so that a probe on a host can tell
// whether that host runs it: the boot id of the kernel (the same inside a
// container and on its host) and either the id of the container or, for a
// process outside a container, its pid with its start time. Fields that
// cannot be read stay empty; with neither a container id nor a pid no host
// is recognised.
type Self struct {
	BootID      string
	ContainerID string
	PID         int
	StartTicks  string
}

var (
	containerInMount  = regexp.MustCompile(`/(?:containers|overlay-containers)/([0-9a-f]{64})/`)
	containerInCgroup = regexp.MustCompile(`(?:^|[/-])([0-9a-f]{64})(?:\.scope)?$`)
	bootID            = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ReadSelf reads Self from /proc (Linux).
func ReadSelf() Self {
	read := func(path string) []byte {
		b, err := os.ReadFile(path) // #nosec G304 -- fixed paths below /proc
		if err != nil {
			return nil
		}
		return b
	}
	inContainer := false
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			inContainer = true
		}
	}
	return selfFrom(read("/proc/sys/kernel/random/boot_id"), read("/proc/self/mountinfo"), read("/proc/self/cgroup"),
		read("/proc/self/stat"), os.Getpid(), inContainer)
}

func selfFrom(boot, mountinfo, cgroup, stat []byte, pid int, inContainer bool) Self {
	var s Self
	if b := strings.TrimSpace(string(boot)); bootID.MatchString(b) {
		s.BootID = b
	}
	if m := containerInMount.FindSubmatch(mountinfo); m != nil {
		s.ContainerID = string(m[1])
	}
	if s.ContainerID == "" {
		for line := range strings.SplitSeq(string(cgroup), "\n") {
			if m := containerInCgroup.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				s.ContainerID = m[1]
				break
			}
		}
	}
	if s.ContainerID != "" || inContainer {
		return s
	}
	// Outside a container: the pid and its start time (field 22 of
	// /proc/<pid>/stat, counted after the command name).
	if i := bytes.LastIndexByte(stat, ')'); i >= 0 {
		if f := strings.Fields(string(stat[i+1:])); len(f) > 19 {
			if _, err := strconv.ParseUint(f[19], 10, 64); err == nil && pid > 0 {
				s.PID, s.StartTicks = pid, f[19]
			}
		}
	}
	return s
}
