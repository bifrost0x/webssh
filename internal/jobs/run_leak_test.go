package jobs

import (
	"context"
	"reflect"
	"testing"
	"testing/synctest"
	"time"
)

// children counts the contexts still registered under the parent of the
// runs. A finished run must leave none behind.
func children(r *Registry) int {
	return reflect.ValueOf(r.runs).Elem().FieldByName("children").Len()
}

func TestRunsWithTimeoutReleaseTheirContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := New(Options{})
		var runs int
		mustRegister(t, r, "tick", Spec{Every: time.Second, Timeout: time.Minute}, func(context.Context) error {
			runs++
			return nil
		})
		r.Start(t.Context())
		time.Sleep(time.Hour)
		synctest.Wait()
		r.mu.Lock()
		n := children(r)
		r.mu.Unlock()
		if n > 1 {
			t.Errorf("%d runs left %d contexts registered under the registry", runs, n)
		}
		shutdown(t, r)
	})
}
