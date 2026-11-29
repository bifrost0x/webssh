package automation

import (
	"encoding/json/jsontext"
	"strings"
	"testing"
)

const oldRecord = `{"id":"r1","runbook_id":"b1","name":"Old","created_at":"2026-01-01T00:00:00+00:00","status":"succeeded",` +
	`"targets":[{"id":"p1","name":"Web","host":"web.test","port":22,"username":"ops","group":null,"status":"succeeded","reason":null,` +
	`"steps":[{"name":"a","status":"succeeded","exit_code":0,"duration":0.5,"reason":null,"stdout":"ok\n","stderr":"","output_truncated":false}]}],` +
	`"finished_at":"2026-01-01T00:00:01+00:00"}`

// Records of 3.4.2 and before read and write unchanged; the members of
// 3.4.3 are read back and only valid values are accepted.
func TestRecordExecutionMembers(t *testing.T) {
	t.Parallel()
	r, err := ParseRun(jsontext.Value(oldRecord))
	if err != nil {
		t.Fatal(err)
	}
	if !SameValue(r.Value(), jsontext.Value(oldRecord)) || strings.Contains(string(r.Value()), "execution") {
		t.Fatalf("old record changed: %s", r.Value())
	}
	r.Targets[0].Steps[0].Execution, r.Targets[0].Steps[0].Recovered = "systemd", true
	again, err := ParseRun(r.Value())
	if err != nil || again.Targets[0].Steps[0].Execution != "systemd" || !again.Targets[0].Steps[0].Recovered {
		t.Fatalf("new members: %+v %v", again, err)
	}
	for _, bad := range []string{`"execution":"cron"`, `"execution":1`, `"recovered":false`, `"recovered":"yes"`} {
		doc := strings.Replace(oldRecord, `"output_truncated":false`, `"output_truncated":false,`+bad, 1)
		if _, err := ParseRun(jsontext.Value(doc)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	// The members belong to detailed steps only.
	short := `{"id":"r2","name":"Old","created_at":"x","status":"failed","targets":[{"id":"p1","name":"Web","host":"h","port":22,` +
		`"username":"u","group":null,"status":"failed","reason":null,"steps":[{"name":"a","status":"failed","exit_code":1,"duration":0,"execution":"setsid"}]}]}`
	if _, err := ParseRun(jsontext.Value(short)); err == nil {
		t.Error("execution on a step without output accepted")
	}
}
