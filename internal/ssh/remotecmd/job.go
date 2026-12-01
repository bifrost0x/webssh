package remotecmd

import (
	"bytes"
	_ "embed"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A job is an automation step that runs on the host apart from the SSH
// session: a runner started with systemd-run (a transient unit) or setsid
// holds the command, writes its output and exit status to a private
// directory of the account (~/.local/state/webssh-jobs/<name>, mode 0700)
// and ends on its own when the step's time limit is over. A lost
// connection or a restart of WebSSH does not end it; WebSSH collects the
// outcome later and then removes the directory.
//
// The programs are fixed text of this package. They travel on stdin to sh
// like Program; the only values in them are Words and, for JobStart, the
// step's command as one single-quoted word (SingleQuote). Nothing is
// written into a file name, a unit name or a unit description but the job
// name, which holds no user data.

// Mechanisms of a job.
const (
	JobSystemd     = "systemd"      // transient system unit (sudo steps)
	JobSystemdUser = "systemd-user" // transient unit of the user manager (lingering accounts)
	JobSetsid      = "setsid"       // runner in its own session
	JobNone        = "none"         // not available: the step runs in the session
)

// JobStreamBytes is the output of one stream a job keeps on the host;
// one byte more marks an overflow.
const JobStreamBytes = 128 << 10

var (
	//go:embed job/common.sh
	jobCommon string
	//go:embed job/probe.sh
	jobProbe string
	//go:embed job/start.sh
	jobStart string
	//go:embed job/runner.sh
	jobRunner string
	//go:embed job/root.sh
	jobRoot string
	//go:embed job/collect.sh
	jobCollect string
	//go:embed job/remove.sh
	jobRemove string
	//go:embed job/cancel.sh
	jobCancel string
	//go:embed job/kill.sh
	jobKill string
)

var jobName = regexp.MustCompile(`^webssh-job-[0-9a-f]{12}-t[0-9]{1,2}-s[0-9]{1,2}-[0-9a-f]{8}$`)

// ValidJobName reports whether name has the form WebSSH gives jobs, the
// only form the programs act on.
func ValidJobName(name string) bool { return jobName.MatchString(name) }

// jobCommand builds a job program: the arguments as Words, then the named
// values as single-quoted words, the shared functions and the program.
func jobCommand(program string, args []string, values [][2]string, timeout time.Duration, maxOutput, maxErr int) (Command, error) {
	var b strings.Builder
	b.WriteString("set --")
	for _, a := range args {
		w, err := Word(a)
		if err != nil {
			return Command{}, err
		}
		b.WriteString(" " + w)
	}
	b.WriteString("\n")
	for _, v := range values {
		b.WriteString(v[0] + "=" + SingleQuote(v[1]) + "\n")
	}
	b.WriteString(jobCommon)
	b.WriteString(program)
	body := b.String()
	if len(body) > MaxProgram {
		return Command{}, errInvalid
	}
	return Command{Line: scriptLine, Stdin: []byte(body), Timeout: timeout, MaxOutput: maxOutput, MaxStderr: maxErr}, nil
}

func seconds(d time.Duration) string {
	return strconv.Itoa(max(1, int(d.Round(time.Second)/time.Second)))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// SelfMatch identifies the running WebSSH for the probe: the boot id of
// its kernel and either the id of its container or its pid with the
// start time from /proc/<pid>/stat. Empty fields are unknown.
type SelfMatch struct {
	BootID      string
	ContainerID string
	PID         int
	StartTicks  string
}

// Probe is the answer of JobProbe.
type Probe struct {
	User string // mechanism for a step without sudo
	Root string // mechanism for a sudo step
	Self bool   // the host runs this WebSSH
}

// JobProbe builds the probe of a host: the job mechanisms it offers and
// whether it runs the WebSSH described by self. It also removes jobs that
// ended or were lost more than two days ago. Nothing else is changed.
func JobProbe(self SelfMatch) (Command, error) {
	pid := ""
	if self.PID > 0 {
		pid = strconv.Itoa(self.PID)
	}
	args := []string{orDash(self.BootID), orDash(self.ContainerID), orDash(pid), orDash(self.StartTicks)}
	return jobCommand(jobProbe, args, nil, 20*time.Second, 4<<10, maxStderr)
}

// ParseJobProbe reads the answer of JobProbe; false for any other text.
func ParseJobProbe(r Result) (Probe, bool) {
	f, ok := jobLine(r.Stdout, "probe", 3)
	if !ok || r.ExitStatus != 0 {
		return Probe{}, false
	}
	known := func(m string, allowed ...string) bool { return m == JobNone || slices.Contains(allowed, m) }
	if !known(f[0], JobSetsid, JobSystemdUser) || !known(f[1], JobSetsid, JobSystemd) || (f[2] != "yes" && f[2] != "no") {
		return Probe{}, false
	}
	return Probe{User: f[0], Root: f[1], Self: f[2] == "yes"}, true
}

// jobLine reads the first line "webssh-job <kind> <n fields>".
func jobLine(out []byte, kind string, n int) ([]string, bool) {
	line, _, _ := bytes.Cut(out, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) != n+2 || f[0] != "webssh-job" || f[1] != kind {
		return nil, false
	}
	return f[2:], true
}

// JobSpec describes the start of a job.
type JobSpec struct {
	Name      string
	Sudo      bool
	Mechanism string // from the probe: Probe.Root for sudo, Probe.User otherwise
	Timeout   time.Duration
	Grace     time.Duration
}

// JobStart builds the start of a step as a job. The command has the
// limits of Shell; with sudo it runs as "sudo -n -- sh -c" does today
// (for a system unit, sudo starts the unit and the unit runs sh as root).
func JobStart(spec JobSpec, command string) (Command, error) {
	if command == "" || len(command) > MaxShellCommand || !utf8.ValidString(command) || strings.IndexByte(command, 0) >= 0 ||
		!ValidJobName(spec.Name) || spec.Timeout <= 0 || spec.Grace <= 0 {
		return Command{}, errInvalid
	}
	mode, mech := "shell", spec.Mechanism
	if spec.Sudo {
		mode = "sudo"
		if mech != JobSystemd {
			mech = JobSetsid
		}
	} else if mech != JobSystemdUser {
		mech = JobSetsid
	}
	program := strings.Replace(jobStart, "RUNNER\n", jobRunner, 1)
	values := [][2]string{{"cmd", command}, {"root", jobRoot}}
	return jobCommand(program, []string{spec.Name, mode, mech, seconds(spec.Timeout), seconds(spec.Grace)}, values, 30*time.Second, 4<<10, maxStderr)
}

// Start outcomes.
const (
	JobStarted     = "started"
	JobUnavailable = "unavailable" // nothing was started
	JobRefused     = "refused"     // sudo refused; nothing was started
)

// Started is the answer of JobStart. Outcome is empty for an answer that
// is not one of the known lines: the job may have started.
type Started struct {
	Outcome   string
	Mechanism string
	Status    int // the exit status of sudo for JobRefused
}

// ParseJobStart reads the answer of JobStart.
func ParseJobStart(r Result) Started {
	if r.ExitStatus != 0 {
		return Started{}
	}
	if f, ok := jobLine(r.Stdout, JobStarted, 1); ok && (f[0] == JobSystemd || f[0] == JobSystemdUser || f[0] == JobSetsid) {
		return Started{Outcome: JobStarted, Mechanism: f[0]}
	}
	if _, ok := jobLine(r.Stdout, JobUnavailable, 0); ok {
		return Started{Outcome: JobUnavailable}
	}
	if f, ok := jobLine(r.Stdout, JobRefused, 1); ok {
		if n, err := strconv.Atoi(f[0]); err == nil && n > 0 && n < 256 {
			return Started{Outcome: JobRefused, Status: n}
		}
	}
	return Started{}
}

// Job states reported by JobCollect.
const (
	JobDone      = "done"
	JobLost      = "lost"
	JobUnstarted = "unstarted" // the runner never started and never will
	JobRunning   = "running"
	JobMissing   = "missing"
)

// JobState is the answer of JobCollect.
type JobState struct {
	State string
	// Mechanism is the one that started the job, empty when unknown.
	Mechanism string
	Exit      int // valid when HasExit
	HasExit   bool
	TimedOut  bool // the job's own time limit ended it
	Stdout    []byte
	Stderr    []byte
	// Over reports a stream that held more than JobStreamBytes.
	Over [2]bool
	// Started and Ended are the step's start and end on the host clock,
	// zero when unknown. Precise reports that both have a fraction of a
	// second.
	Started, Ended time.Time
	Precise        bool
}

// hostTime reads a stamp of collect.sh: seconds since the epoch with an
// optional fraction, or "-". An empty fraction ("123.", BusyBox date
// without %N) counts as whole seconds.
func hostTime(v string) (time.Time, bool, bool) {
	if v == "-" {
		return time.Time{}, false, true
	}
	whole, frac, hasFrac := strings.Cut(v, ".")
	if hasFrac && frac == "" {
		hasFrac = false
	}
	sec, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || sec < 0 || whole == "" || whole[0] < '0' || whole[0] > '9' {
		return time.Time{}, false, false
	}
	var ns int64
	if hasFrac {
		if len(frac) > 9 || frac[0] < '0' || frac[0] > '9' {
			return time.Time{}, false, false
		}
		n, err := strconv.ParseInt((frac + "000000000")[:9], 10, 64)
		if err != nil {
			return time.Time{}, false, false
		}
		ns = n
	}
	return time.Unix(sec, ns), hasFrac, true
}

// RunTime is the step's run time on the host, false when unknown. Whole
// seconds count only when coarse is allowed.
func (s JobState) RunTime(coarse bool) (time.Duration, bool) {
	if s.Started.IsZero() || s.Ended.Before(s.Started) || (!s.Precise && !coarse) {
		return 0, false
	}
	return s.Ended.Sub(s.Started), true
}

// JobCollect builds the collection of a job's outcome: it waits up to
// wait for the job to end and returns its state with the output kept.
func JobCollect(name string, wait time.Duration) (Command, error) {
	if !ValidJobName(name) || wait < 0 {
		return Command{}, errInvalid
	}
	return jobCommand(jobCollect, []string{name, strconv.Itoa(int(wait / time.Second))}, nil, wait+20*time.Second, 2*JobStreamBytes, JobStreamBytes+1)
}

// ParseJobCollect reads the answer of JobCollect.
func ParseJobCollect(r Result) (JobState, bool) {
	if r.ExitStatus != 0 || r.Truncated {
		return JobState{}, false
	}
	line, rest, _ := bytes.Cut(r.Stdout, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 2 || f[0] != "webssh-job" {
		return JobState{}, false
	}
	switch f[1] {
	case JobRunning, JobMissing:
		if len(f) != 2 {
			return JobState{}, false
		}
		return JobState{State: f[1]}, true
	case JobDone, JobLost, JobUnstarted:
	default:
		return JobState{}, false
	}
	if len(f) != 9 || (f[3] != "0" && f[3] != "1") {
		return JobState{}, false
	}
	s := JobState{State: f[1], TimedOut: f[3] == "1"}
	t1, p1, ok1 := hostTime(f[7])
	t2, p2, ok2 := hostTime(f[8])
	if !ok1 || !ok2 {
		return JobState{}, false
	}
	if !t1.IsZero() && !t2.IsZero() {
		s.Started, s.Ended, s.Precise = t1, t2, p1 && p2
	}
	switch f[6] {
	case JobSystemd, JobSystemdUser, JobSetsid:
		s.Mechanism = f[6]
	case "-":
	default:
		return JobState{}, false
	}
	if f[2] != "-" {
		n, err := strconv.Atoi(f[2])
		if err != nil || n < 0 || n > 255 {
			return JobState{}, false
		}
		s.Exit, s.HasExit = n, true
	} else if s.State == JobDone {
		return JobState{}, false
	}
	outSize, err1 := strconv.Atoi(f[4])
	errSize, err2 := strconv.Atoi(f[5])
	if err1 != nil || err2 != nil || outSize != len(rest) || errSize < 0 {
		return JobState{}, false
	}
	s.Stdout, s.Stderr = rest, r.Stderr
	s.Over = [2]bool{len(rest) > JobStreamBytes, errSize > JobStreamBytes || r.StderrTruncated}
	s.Stdout = s.Stdout[:min(len(s.Stdout), JobStreamBytes)]
	s.Stderr = s.Stderr[:min(len(s.Stderr), JobStreamBytes)]
	return s, true
}

// JobRemove builds the removal of a job's directory after its outcome was
// collected or WebSSH gave it up. It also removes the directories of jobs
// that ended or were lost more than two days ago, as the probe does.
func JobRemove(name string) (Command, error) {
	if !ValidJobName(name) {
		return Command{}, errInvalid
	}
	return jobCommand(jobRemove, []string{name}, nil, 15*time.Second, 4<<10, maxStderr)
}

// JobCancel builds the end of a job the user stopped: SIGTERM to the
// step's process group, SIGKILL after grace, and a stop of its unit. For a
// sudo step the signals are sent as root through "sudo -n".
func JobCancel(name, mechanism string, sudo bool, grace time.Duration) (Command, error) {
	if !ValidJobName(name) || grace <= 0 {
		return Command{}, errInvalid
	}
	switch mechanism {
	case JobSystemd, JobSystemdUser, JobSetsid:
	default:
		return Command{}, errInvalid
	}
	flag := "0"
	if sudo {
		flag = "1"
	}
	return jobCommand(jobCancel, []string{name, mechanism, seconds(grace), flag}, [][2]string{{"kill", jobCommon + jobKill}},
		grace+30*time.Second, 4<<10, maxStderr)
}
