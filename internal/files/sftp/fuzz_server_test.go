package sftp

import (
	"context"
	"encoding/binary"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/files"
)

// FuzzServerReplies runs the backend against a server whose replies come
// from the fuzzer: the remote host is untrusted and must not be able to
// panic the process (pkg/sftp decodes in its own goroutine) or make an
// operation hang past its timeout.
func FuzzServerReplies(f *testing.F) {
	enc := func(parts ...[]byte) []byte {
		var out []byte
		for i := 0; i+1 < len(parts); i += 2 {
			out = append(out, parts[i][0])
			out = binary.BigEndian.AppendUint16(out, uint16(len(parts[i+1])))
			out = append(out, parts[i+1]...)
		}
		return out
	}
	f.Add(enc([]byte{fxpAttrs}, attrsBody(0o100644), []byte{fxpHandle}, str([]byte("h")),
		[]byte{fxpData}, str([]byte("abc")), []byte{fxpStatus}, statusBody(fxEOF)))
	f.Add(enc([]byte{fxpAttrs}, attrsBody(0o040755), []byte{fxpHandle}, str([]byte("d")),
		[]byte{fxpName}, append(be32(1), append(append(str([]byte("a")), str(nil)...), attrsBody(0o100600)...)...),
		[]byte{fxpStatus}, statusBody(fxEOF)))
	f.Fuzz(func(t *testing.T, script []byte) {
		var mu sync.Mutex
		next := func() (byte, []byte) {
			mu.Lock()
			defer mu.Unlock()
			if len(script) < 3 {
				return fxpStatus, statusBody(fxFailure)
			}
			typ := script[0]
			n := int(binary.BigEndian.Uint16(script[1:3]))
			script = script[3:]
			n = min(n, len(script))
			body := script[:n]
			script = script[n:]
			return typ, body
		}
		b, _ := newFake(t, Options{OperationTimeout: 2 * time.Second}, func(byte, uint32, *decoder) (byte, []byte) {
			return next()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		_, _ = b.Stat(ctx, "/f", true)
		if rd, err := b.Open(ctx, "/f", files.Range{Length: -1}); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(rd, 1<<20))
			_ = rd.Close()
		}
		if l, err := b.OpenListing(ctx, "/d"); err == nil {
			for range 4 {
				if _, more, err := l.Next(ctx, 100); err != nil || !more {
					break
				}
			}
			_ = l.Close()
		}
		_ = b.Walk(ctx, "/d", files.Budget{MaxMembers: 50, MaxDepth: 4}, func(files.Entry) error { return nil })
		if d := time.Since(start); d > 9*time.Second {
			t.Fatalf("operations took %v", d)
		}
	})
}
