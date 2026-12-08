package sftp

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

// copyExecer hands over the answer the way an SSH channel does, with io.Copy.
type copyExecer struct {
	answer io.Reader
	stdout io.Writer
}

func (e *copyExecer) Exec(_ context.Context, _ string, _ io.Reader, stdout, _ io.Writer) (int, error) {
	e.stdout = stdout
	// Hide WriteTo, so that io.Copy looks for ReadFrom on stdout.
	_, err := io.Copy(stdout, struct{ io.Reader }{e.answer})
	return 0, err
}

// A host that floods the probe must not fill the server's memory.
func TestCollectDirectoryKeepsTheLimitWithCopy(t *testing.T) {
	e := &copyExecer{answer: strings.NewReader(strings.Repeat("x", 4<<20))}
	if _, err := CollectDirectory(t.Context(), e, ""); !errors.Is(err, ErrDirectoryUnsupported) {
		t.Fatalf("flooded probe: %v", err)
	}
	out, ok := e.stdout.(*capped)
	if !ok {
		t.Fatalf("stdout is %T", e.stdout)
	}
	if !out.over || out.buf.Len() > maxDirectoryAnswer {
		t.Fatalf("kept %d bytes, over %v; the limit is %d", out.buf.Len(), out.over, maxDirectoryAnswer)
	}
}
