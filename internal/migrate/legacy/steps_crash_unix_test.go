package legacy

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/bifrost0x/webssh/internal/store/storetest"
)

const stepsCrashEnv = "WEBSSH_STEPS_CRASH_IN"

// TestMigrationCrashHelper is the helper process of TestMigrationCrashInEveryStep: it
// migrates with the full registry and kills itself with SIGKILL inside the
// named step, after the step wrote into the staging transaction.
func TestMigrationCrashHelper(t *testing.T) {
	spec := os.Getenv(stepsCrashEnv)
	if spec == "" {
		t.Skip("helper process for the migration crash test")
	}
	entity, dir, _ := strings.Cut(spec, "|")
	m := StepDeps{Persistent: &testPersistent{}}
	m.wrap = func(s Step) Step {
		return &failingStep{Step: s, target: entity, crash: func() { _ = syscall.Kill(os.Getpid(), syscall.SIGKILL) }}
	}
	_, err := startClosed(stepsOptions(t, dir, m))
	t.Fatalf("no crash in %s: %v", entity, err)
}

// A SIGKILL inside any step leaves no partial state: the next start finds
// S1 (no Go database, the staging directory is cleaned as S6), migrates
// completely, and the legacy data never changed.
func TestMigrationCrashInEveryStep(t *testing.T) {
	t.Parallel()
	for _, entity := range stepEntities(t) {
		t.Run(entity, func(t *testing.T) {
			t.Parallel()
			dir := copyGolden(t)
			before := legacySnapshot(t, dir)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMigrationCrashHelper$", "-test.count=1")
			cmd.Env = append(os.Environ(), stepsCrashEnv+"="+entity+"|"+dir)
			cmd.Env = append(cmd.Env, storetest.HelperTempDir(t)...)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("helper did not fail: %v\n%s", err, out)
			}
			if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatalf("helper ended without SIGKILL: %v\n%s", err, out)
			}
			assertUntouched(t, dir, before)
			o := stepsOptions(t, dir, StepDeps{Persistent: &testPersistent{}})
			if ev := evaluateOnly(t, o); ev.state != S1 {
				t.Fatalf("state after a crash in %s: %s", entity, ev.state)
			}
			assertNoGoDatabase(t, dir)
			st, err := startClosed(o)
			if err != nil || !st.Migrated {
				t.Fatalf("restart: %+v, %v", st, err)
			}
			assertUntouched(t, dir, before)
		})
	}
}
