package remotecmd

import "testing"

// FuzzParseJob feeds output of the job scripts to the job parsers; it
// comes from the managed host and is untrusted.
func FuzzParseJob(f *testing.F) {
	f.Add([]byte("webssh-job probe setsid systemd yes\n"), []byte{}, 0)
	f.Add([]byte("webssh-job done 0 0 3 0 setsid 1700000000.5 1700000001.25\nabc"), []byte{}, 0)
	f.Add([]byte("webssh-job running\n"), []byte("x"), 0)
	f.Fuzz(func(t *testing.T, out, stderr []byte, status int) {
		r := Result{ExitStatus: status, Stdout: out, Stderr: stderr}
		_, _ = ParseJobProbe(r)
		_ = ParseJobStart(r)
		s, ok := ParseJobCollect(r)
		if ok && len(s.Stdout) > JobStreamBytes {
			t.Fatalf("stdout over the stream limit: %d", len(s.Stdout))
		}
	})
}
