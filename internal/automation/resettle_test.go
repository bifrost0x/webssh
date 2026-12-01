package automation

import "testing"

// The outcome of a run after a step was collected: a restart that left
// steps out is an interruption (unknown), only a stop by the user is a
// cancel, and a host refused before anything was sent keeps the run
// failed.
func TestResettleAfterACollection(t *testing.T) {
	t.Parallel()
	step := func(status string) StepResult { return StepResult{Status: status, Detailed: true} }
	for _, c := range []struct {
		name        string
		steps       []string
		other       Target
		run         string
		target      string
		interrupted bool
	}{
		{"restart left a step out", []string{StatusSucceeded, StatusQueued}, Target{Status: StatusSucceeded}, StatusUnknown, StatusUnknown, true},
		{"host not started", []string{StatusSucceeded}, Target{Status: StatusSkipped}, StatusUnknown, StatusSucceeded, false},
		{"user stopped the step", []string{StatusCancelled, StatusQueued}, Target{Status: StatusSucceeded}, StatusCancelled, StatusCancelled, false},
		{"review no longer held", []string{StatusSucceeded}, Target{Status: StatusSkipped, Reason: new("preview_changed")}, StatusFailed, StatusSucceeded, false},
		{"all done", []string{StatusSucceeded, StatusSucceeded}, Target{Status: StatusSucceeded}, StatusSucceeded, StatusSucceeded, false},
		{"failed step", []string{StatusFailed, StatusQueued}, Target{Status: StatusSucceeded}, StatusFailed, StatusFailed, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var steps []StepResult
			for _, s := range c.steps {
				steps = append(steps, step(s))
			}
			r := Run{Targets: []Target{{Steps: steps}, c.other}}
			resettle(&r, 0, 0)
			tg := r.Targets[0]
			if r.Status != c.run || tg.Status != c.target || (tg.Reason != nil && *tg.Reason == "run_interrupted") != c.interrupted {
				t.Fatalf("run %s target %s reason %v", r.Status, tg.Status, tg.Reason)
			}
			for k, st := range tg.Steps {
				if c.steps[k] == StatusQueued && st.Status != StatusSkipped {
					t.Fatalf("step %d %s, want skipped", k, st.Status)
				}
			}
		})
	}
}
