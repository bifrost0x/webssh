package local

import "testing"

// FuzzParse checks that every definition Parse accepts keeps its limits.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"sources":[{"id":"a","path":"/srv/a","roles":["user"],"operation_timeout_seconds":30,"file_mode":"0640"}]}`))
	f.Add([]byte(`{"sources":[{"id":"b","path":"/srv/b","users":["alice"],"max_operations":64,"dir_mode":"0750"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		defs, err := Parse(raw)
		if err != nil {
			return
		}
		for _, d := range defs {
			if d.OperationTimeout <= 0 || d.OperationTimeout > maxOperationTimeout {
				t.Fatalf("operation timeout out of range: %v", d.OperationTimeout)
			}
			if d.MaxOperations < 1 || d.MaxOperations > maxMaxOperations {
				t.Fatalf("max operations out of range: %d", d.MaxOperations)
			}
			if d.FileMode&^0o777 != 0 || d.DirMode&^0o777 != 0 {
				t.Fatalf("mode with special bits: %v %v", d.FileMode, d.DirMode)
			}
		}
	})
}
