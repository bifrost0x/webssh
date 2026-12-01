package automation

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/principal/principaltest"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
	"github.com/bifrost0x/webssh/internal/store/storetest"
)

// A lost connection does not end the step: it finishes on the host and
// WebSSH collects its outcome once it can connect again.
func TestDetachedStepSurvivesALostConnection(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := startRun(t, s, runbookJSON("Upgrade", true, "echo begin; sleep 2; echo end"), "h1")
	waitFor(t, "the runner", func() bool {
		d := hw.jobDirs("h1.test")
		pid, _ := os.ReadFile(filepath.Join(append(d, "")[0], "pid"))
		return len(d) == 1 && len(pid) > 0
	})
	hw.setDown(true)
	time.Sleep(1500 * time.Millisecond)
	hw.setDown(false)
	got := finished(t, s, r.ID, 60*time.Second)
	st := got.Targets[0].Steps[0]
	if got.Status != StatusSucceeded || st.Status != StatusSucceeded || st.Stdout != "begin\nend\n" || st.Execution != remotecmd.JobSetsid {
		t.Fatalf("run after a lost connection: %+v step %+v", got, st)
	}
	if n := openJobCount(t, s); n != 0 || len(hw.jobDirs("h1.test")) != 0 {
		t.Fatalf("job left behind: %d rows, %v", n, hw.jobDirs("h1.test"))
	}
}

// A shutdown of WebSSH leaves the job running; the next start collects
// its outcome into the run record, marked as recovered.
func TestRestartCollectsTheOutcome(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s1 := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := startRun(t, s1, runbookJSON("Upgrade", true, "sleep 2; echo after", "echo never"), "h1")
	waitFor(t, "the job", func() bool { return len(hw.jobDirs("h1.test")) == 1 })
	time.Sleep(100 * time.Millisecond)
	if err := s1.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, err := s1.Run(t.Context(), owner, r.ID)
	if err != nil || before.Status != StatusUnknown || before.Targets[0].Steps[0].Status != StatusUnknown || openJobCount(t, s1) != 1 {
		t.Fatalf("record after the shutdown: %+v %v", before, err)
	}
	s2 := newHostService(t, hw, s1.o.DB, 1, remotecmd.SelfMatch{})
	deadline := time.Now().Add(30 * time.Second)
	for s2.Reconcile(t.Context()) > 0 && time.Now().Before(deadline) {
	}
	got, err := s2.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	st := got.Targets[0].Steps
	// Nobody stopped the run: the restart left the later step out, so the
	// run is interrupted (unknown), not cancelled.
	tr := got.Targets[0]
	if got.Status != StatusUnknown || tr.Status != StatusUnknown || tr.Reason == nil || *tr.Reason != "run_interrupted" ||
		st[0].Status != StatusSucceeded || st[0].Stdout != "after\n" || !st[0].Recovered || st[1].Status != StatusSkipped {
		t.Fatalf("recovered run: %+v", got)
	}
	if v := string(got.Value()); !strings.Contains(v, `"recovered":true`) {
		t.Fatalf("record does not say recovered: %s", v)
	}
	if openJobCount(t, s2) != 0 || len(hw.jobDirs("h1.test")) != 0 {
		t.Fatal("job left behind after the collection")
	}
}

// A cancel by the user ends the work on the host: the step would have
// left its marker four seconds after the start.
func TestUserCancelEndsTheRemoteWork(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	marker := filepath.Join(hw.home("h1.test"), "after")
	r := startRun(t, s, runbookJSON("Long", true, "sleep 4; touch "+marker), "h1")
	waitFor(t, "the job", func() bool { return len(hw.jobDirs("h1.test")) == 1 })
	began := time.Now()
	time.Sleep(300 * time.Millisecond)
	if err := s.Cancel(t.Context(), owner, r.ID, true); err != nil {
		t.Fatal(err)
	}
	got := finished(t, s, r.ID, 30*time.Second)
	st := got.Targets[0].Steps[0]
	if got.Status != StatusCancelled || st.Status != StatusCancelled || st.Reason == nil || *st.Reason != "cancelled" || st.ExitCode == nil {
		t.Fatalf("cancelled run: %+v", got)
	}
	time.Sleep(time.Until(began.Add(5500 * time.Millisecond)))
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the step went on after the cancel")
	}
}

// The job's own time limit ends a step that runs too long; the outcome is
// known, not unknown.
func TestDetachedTimeLimit(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	r := startRun(t, s, `{"name":"Slow","steps":[{"name":"slow","command":"echo begin; sleep 30","timeout":1}]}`, "h1")
	got := finished(t, s, r.ID, 30*time.Second)
	st := got.Targets[0].Steps[0]
	if st.Status != StatusFailed || st.Reason == nil || *st.Reason != "timeout" || st.Stdout != "begin\n" || st.ExitCode == nil {
		t.Fatalf("timed out step: %+v", st)
	}
}

// Hosts run in parallel up to the bound; steps within a host stay in
// order. The steps' own clocks show the overlap; the wall time of the run
// depends on the machine.
func TestParallelHostsWithinTheBound(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 5)
	s := newHostService(t, hw, nil, 2, remotecmd.SelfMatch{})
	stamp := `date +%s%N >> "$HOME/t"; sleep 1; date +%s%N >> "$HOME/t"; echo one`
	r := startRun(t, s, runbookJSON("Par", false, stamp, "echo two"), "h1", "h2", "h3", "h4", "h5")
	got := finished(t, s, r.ID, 60*time.Second)
	if got.Status != StatusSucceeded {
		t.Fatalf("parallel run: %+v", got)
	}
	for _, tg := range got.Targets {
		if tg.Steps[0].Stdout != "one\n" || tg.Steps[1].Stdout != "two\n" {
			t.Fatalf("steps of %s: %+v", tg.ID, tg.Steps)
		}
	}
	if n := hw.maxConnections(); n != 2 {
		t.Fatalf("%d hosts at the same time, want 2", n)
	}
	type span struct{ from, to int64 }
	var spans []span
	for i := 1; i <= 5; i++ {
		raw, err := os.ReadFile(filepath.Join(hw.home("h"+strconv.Itoa(i)+".test"), "t"))
		f := strings.Fields(string(raw))
		if err != nil || len(f) != 2 {
			t.Fatalf("stamps of h%d: %q %v", i, raw, err)
		}
		a, _ := strconv.ParseInt(f[0], 10, 64)
		z, _ := strconv.ParseInt(f[1], 10, 64)
		spans = append(spans, span{a, z})
	}
	overlaps := 0
	for i := range spans {
		for j := i + 1; j < len(spans); j++ {
			if spans[i].from < spans[j].to && spans[j].from < spans[i].to {
				overlaps++
			}
		}
	}
	if overlaps == 0 {
		t.Fatal("no two hosts worked at the same time")
	}
}

// One host at a time is the behaviour before 3.4.3.
func TestOneHostAtATime(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{})
	got := finished(t, s, startRun(t, s, runbookJSON("Seq", false, "sleep 0.3"), "h1", "h2", "h3").ID, 60*time.Second)
	if got.Status != StatusSucceeded || hw.maxConnections() != 1 {
		t.Fatalf("sequential run: %s with %d connections", got.Status, hw.maxConnections())
	}
}

// With stop on error, the first host runs alone: when it fails, no other
// host starts.
func TestStopOnErrorCanaryFails(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 4)
	if err := os.WriteFile(filepath.Join(hw.home("h1.test"), "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newHostService(t, hw, nil, 2, remotecmd.SelfMatch{})
	r := startRun(t, s, runbookJSON("Stop", true, "[ -e fail ] && exit 3; sleep 1; echo done"), "h1", "h2", "h3", "h4")
	got := finished(t, s, r.ID, 60*time.Second)
	want := []string{StatusFailed, StatusSkipped, StatusSkipped, StatusSkipped}
	for i, tg := range got.Targets {
		if tg.Status != want[i] {
			t.Fatalf("target %d: %s, want %s (%+v)", i, tg.Status, want[i], got)
		}
	}
	if got.Status != StatusFailed || hw.maxConnections() != 1 {
		t.Fatalf("run %s with %d hosts at the same time", got.Status, hw.maxConnections())
	}
}

// After the canary succeeded, the other hosts run in parallel; a failed
// host among them stops the start of further hosts, and the hosts already
// working finish.
func TestStopOnErrorWithParallelHosts(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 5)
	if err := os.WriteFile(filepath.Join(hw.home("h2.test"), "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newHostService(t, hw, nil, 2, remotecmd.SelfMatch{})
	stamp := `date +%s%N >> "$HOME/t"; [ -e fail ] && exit 3; sleep 1; date +%s%N >> "$HOME/t"; echo done`
	r := startRun(t, s, runbookJSON("Stop", true, stamp), "h1", "h2", "h3", "h4", "h5")
	got := finished(t, s, r.ID, 60*time.Second)
	want := []string{StatusSucceeded, StatusFailed, StatusSucceeded, StatusSkipped, StatusSkipped}
	for i, tg := range got.Targets {
		if tg.Status != want[i] {
			t.Fatalf("target %d: %s, want %s (%+v)", i, tg.Status, want[i], got)
		}
	}
	if got.Targets[2].Steps[0].Stdout != "done\n" || got.Status != StatusFailed || hw.maxConnections() != 2 {
		t.Fatalf("the running host did not finish: %+v", got)
	}
	// The canary ended before any other host started.
	stamps := func(h string) []int64 {
		raw, _ := os.ReadFile(filepath.Join(hw.home(h), "t"))
		var out []int64
		for f := range strings.FieldsSeq(string(raw)) {
			n, _ := strconv.ParseInt(f, 10, 64)
			out = append(out, n)
		}
		return out
	}
	canary := stamps("h1.test")
	for _, h := range []string{"h2.test", "h3.test"} {
		if st := stamps(h); len(canary) != 2 || len(st) == 0 || st[0] < canary[1] {
			t.Fatalf("%s started at %v, the canary ran %v", h, st, canary)
		}
	}
}

// The host that runs this WebSSH is never the canary: the next host is,
// and the own host still runs last. As the only host it runs.
func TestCanarySkipsTheOwnHost(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	hw.profiles[0] = strings.Replace(hw.profiles[0], `"group":"Lab"`, `"group":"Lab","runs_webssh":true`, 1)
	s := newHostService(t, hw, nil, 3, remotecmd.SelfMatch{})
	stamp := `date +%s%N >> "$HOME/t"; sleep 0.5; date +%s%N >> "$HOME/t"`
	got := finished(t, s, startRun(t, s, runbookJSON("Own", true, stamp), "h1", "h2", "h3").ID, 60*time.Second)
	if got.Status != StatusSucceeded {
		t.Fatalf("run: %+v", got)
	}
	times := func(h string) (int64, int64) {
		raw, _ := os.ReadFile(filepath.Join(hw.home(h), "t"))
		f := strings.Fields(string(raw))
		if len(f) != 2 {
			t.Fatalf("stamps of %s: %q", h, raw)
		}
		a, _ := strconv.ParseInt(f[0], 10, 64)
		z, _ := strconv.ParseInt(f[1], 10, 64)
		return a, z
	}
	start1, _ := times("h1.test")
	_, end2 := times("h2.test")
	start3, end3 := times("h3.test")
	if start3 < end2 || start1 < end3 {
		t.Fatalf("order: canary h2 must end before h3 starts, the own host h1 must start last")
	}
	only := finished(t, s, startRun(t, s, runbookJSON("Only", true, "true"), "h1").ID, 60*time.Second)
	if only.Status != StatusSucceeded {
		t.Fatalf("the own host as the only host: %+v", only)
	}
}

// Without stop on error there is no canary: the first hosts start
// together.
func TestNoCanaryWithoutStopOnError(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	s := newHostService(t, hw, nil, 3, remotecmd.SelfMatch{})
	got := finished(t, s, startRun(t, s, runbookJSON("All", false, "sleep 1"), "h1", "h2", "h3").ID, 60*time.Second)
	if got.Status != StatusSucceeded || hw.maxConnections() != 3 {
		t.Fatalf("run %s with %d hosts at the same time", got.Status, hw.maxConnections())
	}
}

// Parallel hosts share the output budget in equal parts, whatever order
// they finish in.
func TestParallelOutputBudgetIsFair(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 2)
	s := newHostService(t, hw, nil, 2, remotecmd.SelfMatch{})
	big := "head -c 9000 /dev/zero | tr '\\0' x"
	r := startRun(t, s, runbookJSON("Big", false, big, big, big, big, big, big), "h1", "h2")
	got := finished(t, s, r.ID, 60*time.Second)
	share := RunOutputBytes / 2
	for _, tg := range got.Targets {
		n := 0
		for _, st := range tg.Steps {
			n += len(st.Stdout) + len(st.Stderr)
		}
		if n != share {
			t.Fatalf("%s kept %d bytes, want %d", tg.ID, n, share)
		}
	}
	if got.outputBytes() > RunOutputBytes {
		t.Fatal("run above its output budget")
	}
}

// A user's session quota limits parallel hosts; they wait instead of
// failing.
func TestParallelHostsWaitForTheSessionQuota(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	hw.sessions = 1
	s := newHostService(t, hw, nil, 3, remotecmd.SelfMatch{})
	got := finished(t, s, startRun(t, s, runbookJSON("Quota", false, "sleep 0.3"), "h1", "h2", "h3").ID, 60*time.Second)
	if got.Status != StatusSucceeded || hw.maxConnections() != 1 {
		t.Fatalf("run under a quota of one session: %+v, %d connections", got, hw.maxConnections())
	}
}

// A host marked "runs WebSSH" runs last and alone; the review warns.
func TestMarkedOwnHostRunsLast(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	hw.profiles[1] = strings.Replace(hw.profiles[1], `"group":"Lab"`, `"group":"Lab","runs_webssh":true`, 1)
	s := newHostService(t, hw, nil, 3, remotecmd.SelfMatch{})
	stamp := `date +%s%N >> "$HOME/t"; sleep 0.5; date +%s%N >> "$HOME/t"`
	b, err := s.SaveRunbook(t.Context(), owner, []byte(runbookJSON("Own", false, stamp)))
	if err != nil {
		t.Fatal(err)
	}
	preview, err := s.Preview(t.Context(), owner, "s", []byte(`{"runbook_id":"`+b.ID+`","profile_ids":["h1","h2","h3"]}`))
	if err != nil || strings.Count(string(preview), `"runs_webssh":true`) != 1 {
		t.Fatalf("review without the warning: %s %v", preview, err)
	}
	// The review says how the run works its hosts.
	if !strings.Contains(string(preview), `"max_parallel_hosts":3`) || !strings.Contains(string(preview), `"detached_steps":true`) {
		t.Fatalf("review without the run settings: %s", preview)
	}
	got := finished(t, s, startRun(t, s, runbookJSON("Own", false, stamp), "h1", "h2", "h3").ID, 60*time.Second)
	if got.Status != StatusSucceeded {
		t.Fatalf("run: %+v", got)
	}
	times := func(h string) (int64, int64) {
		raw, _ := os.ReadFile(filepath.Join(hw.home(h), "t"))
		f := strings.Fields(string(raw))
		a, _ := strconv.ParseInt(f[0], 10, 64)
		z, _ := strconv.ParseInt(f[1], 10, 64)
		return a, z
	}
	_, end1 := times("h1.test")
	start3, end3 := times("h3.test")
	start2, _ := times("h2.test")
	if start2 < end1 || start2 < end3 {
		t.Fatalf("the own host started before the others ended")
	}
	if _, end := times("h1.test"); start3 > end {
		t.Fatalf("the other hosts did not run in parallel")
	}
}

// The probe finds the host that runs this WebSSH: such hosts run one at
// a time, after the others, and are recorded so the next review can warn
// about them (the review itself is covered by TestMarkedOwnHostRunsLast).
func TestProbedOwnHostRunsAlone(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 3)
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	stat, _ := os.ReadFile("/proc/self/stat")
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	self := remotecmd.SelfMatch{BootID: strings.TrimSpace(string(boot)), PID: os.Getpid(), StartTicks: fields[19]}
	s := newHostService(t, hw, nil, 3, self)
	lock := `mkdir "$SHARED/lock" || exit 7; sleep 0.3; rmdir "$SHARED/lock"`
	got := finished(t, s, startRun(t, s, runbookJSON("Self", false, lock), "h1", "h2", "h3").ID, 60*time.Second)
	if got.Status != StatusSucceeded {
		t.Fatalf("hosts running WebSSH overlapped: %+v", got)
	}
	found, err := s.selfHosts(t.Context(), owner)
	if err != nil || len(found) != 3 {
		t.Fatalf("probe results: %v %v", found, err)
	}
	// A probe that does not find WebSSH clears the mark.
	other := newHostService(t, hw, s.o.DB, 3, remotecmd.SelfMatch{BootID: self.BootID, PID: self.PID, StartTicks: "1"})
	finished(t, other, startRun(t, other, runbookJSON("Again", false, "true"), "h1").ID, 30*time.Second)
	if found, _ := other.selfHosts(t.Context(), owner); len(found) != 2 || !found["h1"].IsZero() {
		t.Fatalf("mark after a negative probe: %v", found)
	}
}

// A host without a job mechanism runs the step in the session, as
// before, and the record says so.
func TestAttachedFallbackIsRecorded(t *testing.T) {
	t.Parallel()
	w := newWorld()
	s, err := New(Options{DB: storetest.Open(t, Schema()), Jobs: storetest.Open(t, JobsSchema()), Records: w, Passwords: w, Keys: w, HostTrust: w, Resolver: w,
		Dialer: w, Switches: w, Quotas: w, StepUp: &principaltest.StepUp{}, Detach: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Shutdown(context.Background()) })
	got := finished(t, s, startRun(t, s, `{"name":"Fake","steps":[{"name":"a","command":"x"}]}`, "p1").ID, 30*time.Second)
	if st := got.Targets[0].Steps[0]; got.Status != StatusSucceeded || st.Execution != executionAttached || st.Stdout != "ok x\n" {
		t.Fatalf("attached run: %+v", got)
	}
}

// A shutdown of WebSSH during a step in the session interrupts the run;
// the record does not claim that somebody stopped it.
func TestShutdownDuringAnAttachedStepIsAnInterruption(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 1)
	s := newHostService(t, hw, nil, 1, remotecmd.SelfMatch{}, func(o *Options) { o.Detach = false })
	marker := filepath.Join(hw.home("h1.test"), "began")
	r := startRun(t, s, runbookJSON("Attached", true, "touch "+marker+"; sleep 20"), "h1")
	waitFor(t, "the step", func() bool { _, err := os.Stat(marker); return err == nil })
	time.Sleep(200 * time.Millisecond)
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	st := got.Targets[0].Steps[0]
	if st.Status != StatusUnknown || st.Reason == nil || *st.Reason != "run_interrupted" {
		t.Fatalf("step after a shutdown: %+v", st)
	}
}

// A host that waits for a free SSH session of the user's quota stays
// queued and says why; a shutdown during the wait is no failed connection.
func TestHostWaitingForASessionSaysSo(t *testing.T) {
	t.Parallel()
	hw := newHostWorld(t, 2)
	hw.sessions = 1
	s := newHostService(t, hw, nil, 2, remotecmd.SelfMatch{}, func(o *Options) { o.Detach = false })
	r := startRun(t, s, runbookJSON("Quota", false, "sleep 20"), "h1", "h2")
	var live Run
	waitFor(t, "a waiting host", func() bool {
		got, err := s.Run(t.Context(), owner, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		live = got
		return got.Targets[0].Waiting || got.Targets[1].Waiting
	})
	w := 1
	if live.Targets[0].Waiting {
		w = 0
	}
	if live.Targets[w].Status != StatusQueued || !strings.Contains(string(live.Value()), `"waiting_for_session":true`) ||
		strings.Contains(string(live.document()), "waiting_for_session") {
		t.Fatalf("waiting host: %+v", live.Targets[w])
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Run(t.Context(), owner, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tg := got.Targets[w]; tg.Waiting || tg.Reason == nil || *tg.Reason != "run_interrupted" {
		t.Fatalf("host that waited when WebSSH shut down: %+v", tg)
	}
}
