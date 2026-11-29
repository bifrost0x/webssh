package smb

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/principal"
)

// TestLabConnectionReset: the connection of a source is reset during an
// upload and during a download. The upload leaves no temporary file, the
// download reports the lost source, and the registry frees the slot of
// the source at once, without waiting for the idle sweep.
func TestLabConnectionReset(t *testing.T) {
	for _, tg := range labTargets(t) {
		t.Run(tg.name, func(t *testing.T) {
			ctx := t.Context()
			direct := connectLab(t, tg, nil)
			dir := labDir(t, direct)
			writeFile(t, direct, dir+"/down.bin", strings.Repeat("d", 8<<20), files.WriteOptions{Exclusive: true})

			p := newProxy(t, tg.port)
			cfg := labConfig(t, p.port(), p.dial)
			b := connectLab(t, tg, &cfg)
			src := &stallingReader{after: 4 << 20, stall: p.close}
			_, err := b.Write(ctx, dir+"/up.bin", io.LimitReader(src, 64<<20), files.WriteOptions{Size: 64 << 20})
			wantCode(t, err, fault.SourceUnavailable)
			noTemps(t, direct, dir)

			p = newProxy(t, tg.port)
			cfg = labConfig(t, p.port(), p.dial)
			b = connectLab(t, tg, &cfg)
			r, err := b.Open(ctx, dir+"/down.bin", files.Range{Length: -1})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if _, err := io.ReadFull(r, make([]byte, 1<<20)); err != nil {
				t.Fatal(err)
			}
			p.close()
			_, err = io.Copy(io.Discard, r)
			wantCode(t, err, fault.SourceUnavailable)

			p = newProxy(t, tg.port)
			cfg = labConfig(t, p.port(), p.dial)
			b = connectLab(t, tg, &cfg)
			reg := files.NewRegistry(files.RegistryOptions{})
			t.Cleanup(reg.Shutdown)
			who := principal.Principal{UserID: 1, SessionID: "s1", Username: "u"}
			id, err := reg.Add(who, files.SourceSMBQuick, b.Descriptor(), b)
			if err != nil {
				t.Fatal(err)
			}
			p.close()
			deadline := time.Now().Add(2 * time.Second)
			for {
				if _, _, err := reg.Describe(who, id); err != nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("a source with a lost connection is still registered")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}
