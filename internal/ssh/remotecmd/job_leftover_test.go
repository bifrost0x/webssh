package remotecmd_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// groupAlive reports whether a process of process group pgid runs.
func groupAlive(pgid int) bool {
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, p := range stats {
		b, err := os.ReadFile(p) // #nosec G304 -- files below /proc
		if err != nil {
			continue
		}
		f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		if len(f) > 2 && f[0] != "Z" && f[2] == strconv.Itoa(pgid) {
			return true
		}
	}
	return false
}

// After the time limit or a cancel, a process the step started that
// ignores SIGTERM does not outlive the step: the job reports its end only
// once nothing of the step runs.
func TestJobEndsWhatTheStepLeft(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"time limit", "cancel"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			l := newLocal(t)
			name := testJobName()
			marker := filepath.Join(l.home, "marker")
			step := `sh -c 'trap "" TERM; sleep 25; touch ` + marker + `' & wait`
			limit := time.Second
			if how == "cancel" {
				limit = time.Minute
			}
			startJob(t, l, name, step, limit)
			dir := filepath.Join(l.home, ".local/state/webssh-jobs", name)
			var cpid int
			waitPID(t, filepath.Join(dir, "cpid"), &cpid)
			time.Sleep(300 * time.Millisecond)
			if how == "cancel" {
				// A grace longer than the runner's two seconds for the
				// output readers: the cancel alone would see the end of
				// the step's shell and stop there.
				c, _ := remotecmd.JobCancel(name, remotecmd.JobSetsid, false, 4*time.Second)
				if _, err := remotecmd.Run(t.Context(), l, c); err != nil {
					t.Fatal(err)
				}
			}
			s := until(t, l, name, 20*time.Second)
			if s.State != remotecmd.JobDone || (how == "time limit") != s.TimedOut {
				t.Fatalf("job: %+v", s)
			}
			if groupAlive(cpid) {
				t.Fatal("a process of the step outlived the job")
			}
		})
	}
}

func waitPID(t *testing.T, path string, pid *int) {
	t.Helper()
	for range 100 {
		if n, err := readPID(path); err == nil && n > 1 {
			*pid = n
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no pid")
}
