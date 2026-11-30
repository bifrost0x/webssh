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

// The members of 3.4.3 are part of the answer, never of the stored
// record: 3.4.2 refuses a record with members it does not know, and its
// reading is the one ParseRun keeps.
func TestRecordExecutionMembers(t *testing.T) {
	t.Parallel()
	r, err := ParseRun(jsontext.Value(oldRecord))
	if err != nil {
		t.Fatal(err)
	}
	if !SameValue(r.Value(), jsontext.Value(oldRecord)) || !SameValue(r.document(), jsontext.Value(oldRecord)) {
		t.Fatalf("old record changed: %s", r.Value())
	}
	r.Targets[0].Steps[0].Execution, r.Targets[0].Steps[0].Recovered = "systemd", true
	view := string(r.Value())
	if !strings.Contains(view, `"execution":"systemd"`) || !strings.Contains(view, `"recovered":true`) {
		t.Fatalf("answer without the members of 3.4.3: %s", view)
	}
	if !SameValue(r.document(), jsontext.Value(oldRecord)) {
		t.Fatalf("stored record carries members 3.4.2 refuses: %s", r.document())
	}
	if _, err := ParseRun(r.Value()); err == nil {
		t.Fatal("a record with execution was read; 3.4.2 refuses it")
	}
}

// Both schemas stay at the versions 3.4.2 knows: a newer version stops
// 3.4.2 at the start ("database is at version 3, code knows 2").
func TestSchemaStaysAt342(t *testing.T) {
	t.Parallel()
	if n := len(Schema().Migrations); n != 2 {
		t.Fatalf("automation schema has %d migrations; 3.4.2 knows 2", n)
	}
	for _, m := range Schema().Migrations {
		if strings.Contains(m.SQL, "automation_jobs") || strings.Contains(m.SQL, "automation_step_facts") {
			t.Fatalf("migration %d creates a table of the jobs database", m.Version)
		}
	}
}
