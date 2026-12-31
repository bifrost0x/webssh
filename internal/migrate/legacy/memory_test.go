package legacy

import (
	"runtime"
	"testing"
)

// The memory of the stores is back with the system when the database is
// written to disk. Under the memory limit of a container the page cache
// needs it, and nothing after the last step allocates enough to start a
// collection. Not parallel: other tests would use the heap as well.
func TestMemoryIsReturnedBeforeTheCommit(t *testing.T) {
	const garbage = 128 << 20
	o := testOptions(t, copyGolden(t))
	var kept uint64
	o.checkpoint = func(point string) {
		switch point {
		case PointWritten:
			b := make([]byte, garbage)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			runtime.KeepAlive(b)
		case PointCommitted:
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			kept = m.HeapSys - m.HeapReleased
		}
	}
	if _, err := startClosed(o); err != nil {
		t.Fatal(err)
	}
	if kept == 0 || kept >= garbage {
		t.Fatalf("%d MiB of the heap kept while the database is written", kept>>20)
	}
}
