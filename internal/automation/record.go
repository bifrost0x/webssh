package automation

import (
	"encoding/json/jsontext"
	"math"
	"slices"
	"strconv"

	"github.com/bifrost0x/webssh/internal/pyjson"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// Limits of the run history (automation_service.py, automation_transport.py).
const (
	MaxRuns         = 50
	MaxRunTargets   = 50
	StepOutputBytes = 8 << 10
	RunOutputBytes  = 64 << 10
	maxDuration     = 1801
)

// Outcomes of runs, targets and steps.
const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusUnknown   = "unknown"
	StatusCancelled = "cancelled"
	StatusSkipped   = "skipped"
)

func terminal(s string) bool {
	switch s {
	case StatusSucceeded, StatusFailed, StatusUnknown, StatusCancelled, StatusSkipped:
		return true
	}
	return false
}

func knownStatus(s string) bool { return terminal(s) || s == StatusQueued || s == StatusRunning }

// connectionReasons are the reasons of a target (CONNECTION_REASONS).
var connectionReasons = []string{"host_key_required", "host_key_changed", "host_key_revoked",
	"authentication_failed", "connect_timeout", "connection_failed", "preview_changed", "key_unavailable",
	"credential_missing", "vault_locked", "run_interrupted", "tailscale_route_restricted"}

// stepReasons are the reasons of a step (STEP_REASONS).
var stepReasons = []string{"nonzero_exit", "timeout", "cancelled", "output_limit",
	"channel_lost", "acknowledgement_lost", "dispatch_failed", "run_interrupted"}

// Member orders of a record as the Python release creates it. A record
// read from storage keeps the order it was written in; members added
// later go to the end, as in a Python dict.
var (
	runOrder    = []string{"id", "runbook_id", "name", "created_at", "status", "targets", "schedule_id", "claim_id", "finished_at"}
	targetOrder = []string{"id", "name", "host", "port", "username", "group", "status", "reason", "steps"}
	stepOrder   = []string{"name", "status", "exit_code", "duration", "reason", "stdout", "stderr", "output_truncated"}
	// stepExtras are the members of 3.4.3 that the answers carry: how a
	// step ran on the host and that its outcome was collected after a
	// restart. The stored record never has them (3.4.2 refuses a record
	// with unknown members); they are kept in the jobs database
	// (stepFacts) and joined when the history is read.
	stepExtras = []string{"execution", "recovered"}
	// runExtras are the members of 3.4.3 a run carries in the answers
	// only.
	runExtras    = []string{"stoppable", "stopping"}
	targetExtras = []string{"waiting_for_session", "collection_attention"}
)

// Executions of a step (member "execution"): a job of a mechanism of
// remotecmd, or "attached" when the host offers none and the step ran in
// the SSH session as before 3.4.3.
const executionAttached = "attached"

var executions = []string{remotecmd.JobSystemd, remotecmd.JobSystemdUser, remotecmd.JobSetsid, executionAttached}

// Run is one record of the run history.
type Run struct {
	order      []string
	ID         string
	RunbookID  *string
	Name       string
	CreatedAt  string
	Status     string
	Targets    []Target
	ScheduleID *string
	ClaimID    *string
	// Finished reports the member finished_at; FinishedAt may still be
	// null in a stored record.
	Finished   bool
	FinishedAt *string
	// Stoppable: a step of the run that no longer runs here (WebSSH
	// restarted) may still run on its host and no stop was asked for
	// yet. Sent as "stoppable" in the answers, never stored.
	Stoppable bool
	// Stopping: such a step was stopped and the stop has not reached its
	// host yet. The run cannot be deleted before. Sent as "stopping",
	// never stored.
	Stopping bool
}

// Target is one host of a run.
type Target struct {
	order    []string
	ID       string
	Name     string
	Host     string
	Port     int64
	Username string
	Group    *string
	Status   string
	Reason   *string
	Steps    []StepResult
	// Waiting: the target waits for a free SSH session of the user's
	// quota. Sent as "waiting_for_session" while the run is live, never
	// stored.
	Waiting bool
	// Attention is the reason the host refused the last sign-in of the
	// collection of an open step of this target (collectBlocks). Sent as
	// "collection_attention", never stored.
	Attention string
}

// StepResult is the outcome of one step on one host. Records of early
// releases have no output members (Detailed false).
type StepResult struct {
	order    []string
	Name     string
	Status   string
	ExitCode *int64
	// Duration is the number text Python prints for the seconds.
	Duration  string
	Detailed  bool
	Reason    *string
	Stdout    string
	Stderr    string
	Truncated bool
	// Execution is the member "execution", empty when absent (records
	// before 3.4.3, steps that never reached a host).
	Execution string
	// Recovered marks an outcome collected after a restart of WebSSH.
	Recovered bool
}

//go:fix inline

func strOrNull(s *string) jsontext.Value {
	if s == nil {
		return jsontext.Value("null")
	}
	return pyjson.String(*s)
}

// ordered emits the present members in the stored order, then the rest
// in the canonical order.
func ordered(stored, canonical []string, values map[string]jsontext.Value) jsontext.Value {
	var out []pyjson.Member
	seen := map[string]bool{}
	for _, list := range [][]string{stored, canonical} {
		for _, name := range list {
			if v, ok := values[name]; ok && !seen[name] {
				seen[name] = true
				out = append(out, pyjson.Member{Name: name, Value: v})
			}
		}
	}
	return pyjson.Object(out)
}

// Value is the record as sent, with the members of 3.4.3 (stepExtras):
// member order kept.
func (r *Run) Value() jsontext.Value { return r.render(true) }

// document is the record as stored: the members of 3.4.2 only, so that
// 3.4.2 reads the history written by this release.
func (r *Run) document() jsontext.Value { return r.render(false) }

func (r *Run) render(extras bool) jsontext.Value {
	targets := make([]jsontext.Value, len(r.Targets))
	for i := range r.Targets {
		targets[i] = r.Targets[i].value(extras)
	}
	v := map[string]jsontext.Value{
		"id": pyjson.String(r.ID), "name": pyjson.String(r.Name), "created_at": pyjson.String(r.CreatedAt),
		"status": pyjson.String(r.Status), "targets": pyjson.Array(targets),
	}
	if r.RunbookID != nil {
		v["runbook_id"] = pyjson.String(*r.RunbookID)
	}
	if r.ScheduleID != nil {
		v["schedule_id"] = pyjson.String(*r.ScheduleID)
	}
	if r.ClaimID != nil {
		v["claim_id"] = pyjson.String(*r.ClaimID)
	}
	if r.Finished {
		v["finished_at"] = strOrNull(r.FinishedAt)
	}
	if extras && r.Stoppable {
		v["stoppable"] = jsonBool(true)
	}
	if extras && r.Stopping {
		v["stopping"] = jsonBool(true)
	}
	return ordered(r.order, slices.Concat(runOrder, runExtras), v)
}

func (t *Target) value(extras bool) jsontext.Value {
	steps := make([]jsontext.Value, len(t.Steps))
	for i := range t.Steps {
		steps[i] = t.Steps[i].value(extras)
	}
	v := map[string]jsontext.Value{
		"id": pyjson.String(t.ID), "name": pyjson.String(t.Name), "host": pyjson.String(t.Host),
		"port": jsontext.Value(strconv.FormatInt(t.Port, 10)), "username": pyjson.String(t.Username),
		"group": strOrNull(t.Group), "status": pyjson.String(t.Status), "reason": strOrNull(t.Reason),
		"steps": pyjson.Array(steps),
	}
	if extras && t.Waiting {
		v["waiting_for_session"] = jsonBool(true)
	}
	if extras && t.Attention != "" {
		v["collection_attention"] = pyjson.String(t.Attention)
	}
	return ordered(t.order, slices.Concat(targetOrder, targetExtras), v)
}

func (s *StepResult) value(extras bool) jsontext.Value {
	exit := jsontext.Value("null")
	if s.ExitCode != nil {
		exit = jsontext.Value(strconv.FormatInt(*s.ExitCode, 10))
	}
	v := map[string]jsontext.Value{
		"name": pyjson.String(s.Name), "status": pyjson.String(s.Status), "exit_code": exit,
		"duration": jsontext.Value(s.Duration),
	}
	if s.Detailed {
		v["reason"] = strOrNull(s.Reason)
		v["stdout"] = pyjson.String(s.Stdout)
		v["stderr"] = pyjson.String(s.Stderr)
		v["output_truncated"] = jsonBool(s.Truncated)
		if extras && s.Execution != "" {
			v["execution"] = pyjson.String(s.Execution)
		}
		if extras && s.Recovered {
			v["recovered"] = jsonBool(true)
		}
	}
	return ordered(s.order, slices.Concat(stepOrder, stepExtras), v)
}

// clone returns a deep copy, so a snapshot never shares a slice with
// the running record.
func (r *Run) clone() Run {
	c := *r
	c.Targets = slices.Clone(r.Targets)
	for i := range c.Targets {
		c.Targets[i].Steps = slices.Clone(r.Targets[i].Steps)
	}
	return c
}

// outputBytes is the stdout and stderr of the run in UTF-8 bytes.
func (r *Run) outputBytes() int {
	n := 0
	for _, t := range r.Targets {
		for _, s := range t.Steps {
			n += len(s.Stdout) + len(s.Stderr)
		}
	}
	return n
}

// durationText is round(seconds, 2) as Python prints it.
func durationText(seconds float64) string {
	// A record holds at most maxDuration: a step collected long after its
	// start (WebSSH was down) must not make the history unreadable.
	return pyjson.FloatRepr(math.Round(min(seconds, maxDuration)*100) / 100)
}
