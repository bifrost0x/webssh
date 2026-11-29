package files_test

import (
	"context"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/filestest"
)

const suffix = "0123456789abcdef01234567"

func TestIsTempName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		".webssh-write-" + suffix + ".tmp":            true,
		".webssh-tmp-" + suffix + ".tmp":              true,
		".report.pdf.webssh-write-" + suffix + ".tmp": true,
		".webssh-write-" + suffix + ".tmp.keep":       false,
		"webssh-write-" + suffix + ".tmp":             false,
		".webssh-write-" + suffix[:23] + ".tmp":       false,
		".webssh-write-" + suffix + "0.tmp":           false,
		".webssh-write-0123456789ABCDEF01234567.tmp":  false,
		".a.webssh-recovery-" + suffix + ".bak":       false,
		".webssh-other-" + suffix + ".tmp":            false,
		"notes.tmp":                                   false,
	} {
		if got := files.IsTempName(name); got != want {
			t.Errorf("IsTempName(%q) = %v", name, got)
		}
	}
}

// eventually waits for cond, the cleanup runs in the background.
func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("condition not reached")
}

func exists(b *filestest.Backend, p string) bool { return b.Has(p) }

// A listing deletes only temporary files of WebSSH left unchanged for a
// day: no fresh one, no directory or link of that name, no other file.
func TestListingRemovesStaleTemporaryFiles(t *testing.T) {
	t.Parallel()
	f := newFixture(t, files.Options{})
	now := *f.now
	stale, fresh := ".webssh-write-"+suffix+".tmp", ".webssh-tmp-"+"fedcba9876543210fedcba98"+".tmp"
	smbStale := ".big.iso.webssh-write-" + "aaaaaaaaaaaaaaaaaaaaaaaa" + ".tmp"
	f.b.SetClock(func() time.Time { return now.Add(-files.StaleTempAge - time.Minute) })
	f.b.PutFile("/d/"+stale, []byte("part"))
	f.b.PutFile("/d/"+smbStale, []byte("part"))
	f.b.PutFile("/d/.a.webssh-recovery-"+suffix+".bak", []byte("old"))
	f.b.PutFile("/d/report.tmp", []byte("x"))
	f.b.PutFile("/d/.webssh-write-"+"bbbbbbbbbbbbbbbbbbbbbbbb"+".tmp/inner", []byte("x"))
	f.b.PutLink("/d/.webssh-write-"+"cccccccccccccccccccccccc"+".tmp", "/d/report.tmp")
	special := map[string]uint32{"dddddddddddddddddddddddd": 0o010644, "eeeeeeeeeeeeeeeeeeeeeeee": 0o140755, "ffffffffffffffffffffffff": 0o020600}
	for hex, mode := range special {
		f.b.PutSpecial("/d/.webssh-write-"+hex+".tmp", mode)
	}
	f.b.SetClock(func() time.Time { return now.Add(-time.Hour) })
	f.b.PutFile("/d/"+fresh, []byte("running"))

	if _, err := f.svc.List(context.Background(), caller(alice), f.id, "r1", "/d", ""); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return !exists(f.b, "/d/"+stale) && !exists(f.b, "/d/"+smbStale) })
	f.reg.Shutdown()
	for _, keep := range []string{fresh, ".a.webssh-recovery-" + suffix + ".bak", "report.tmp",
		".webssh-write-bbbbbbbbbbbbbbbbbbbbbbbb.tmp/inner", ".webssh-write-cccccccccccccccccccccccc.tmp"} {
		if !exists(f.b, "/d/"+keep) {
			t.Errorf("%s was deleted", keep)
		}
	}
	for hex := range special {
		if !exists(f.b, "/d/.webssh-write-"+hex+".tmp") {
			t.Errorf("special file %s was deleted", hex)
		}
	}
}

type leftoverBackend struct {
	*filestest.Backend
	left []string
}

func (b leftoverBackend) Leftovers() []string { return b.left }

// Temporary files a closed backend could not delete are deleted on the
// next source of the same user and target, and only there.
func TestLeftoversRemovedOnNextSource(t *testing.T) {
	t.Parallel()
	f := newFixture(t, files.Options{})
	desc := files.Descriptor{Kind: files.KindSFTP, Label: "a@h", Endpoint: "h:22", Target: "a@h:22", Protocol: "SFTP", Ephemeral: true}
	left := "/data/a/.webssh-write-" + suffix + ".tmp"
	fifo := "/data/a/.webssh-write-aaaaaaaaaaaaaaaaaaaaaaaa.tmp"
	notTemp := "/data/a/data.txt"
	dead := leftoverBackend{filestest.New(), []string{left, notTemp, fifo}}
	id, err := f.reg.Add(alice, files.SourceSFTPQuick, desc, dead)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.reg.Close(alice, id); err != nil {
		t.Fatal(err)
	}

	server := func() *filestest.Backend {
		b := filestest.New()
		b.PutFile(left, []byte("part"))
		b.PutFile(notTemp, []byte("keep"))
		b.PutSpecial(fifo, 0o010644)
		return b
	}
	other := desc
	other.Target = "b@h:22"
	elsewhere, foreign := server(), server()
	if _, err := f.reg.Add(alice, files.SourceSFTPQuick, other, elsewhere); err != nil {
		t.Fatal(err)
	}
	if _, err := f.reg.Add(bob, files.SourceSFTPQuick, desc, foreign); err != nil {
		t.Fatal(err)
	}
	next := server()
	if _, err := f.reg.Add(alice, files.SourceSFTPQuick, desc, next); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return !exists(next, left) })
	f.reg.Shutdown()
	if !exists(next, notTemp) || !exists(next, fifo) {
		t.Fatal("a file that is no regular temporary file was deleted")
	}
	for _, b := range []*filestest.Backend{elsewhere, foreign} {
		if !exists(b, left) {
			t.Fatal("leftovers deleted on another target or for another user")
		}
	}
}
