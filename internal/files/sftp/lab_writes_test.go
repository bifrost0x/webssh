//go:build lab

package sftp_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	json "encoding/json/v2"

	"golang.org/x/crypto/ssh"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/files/sftp"
	"github.com/bifrost0x/webssh/internal/netpolicy"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/ssh/hostkey"
	"github.com/bifrost0x/webssh/internal/store/storetest"
)

// windowsLab is the Windows Server VM of the lab (tests/lab, up.sh
// --windows) as runtime/lab.json lists it.
type windowsLab struct {
	Host string `json:"host"`
	SSH  struct {
		Port         int               `json:"port"`
		User         string            `json:"user"`
		KeyFile      string            `json:"key_file"`
		Fingerprints map[string]string `json:"host_key_fingerprints"`
	} `json:"ssh"`
}

type keySource struct{ signer ssh.Signer }

func (k keySource) Signer(context.Context, int64, string) (ssh.Signer, error) {
	return k.signer, nil
}

// openWindows opens the built-in OpenSSH server of the Windows VM. The
// test is skipped when the inventory lists no Windows VM or the VM does
// not answer; WEBSSH_LAB_WINDOWS_REQUIRED=1 turns that into a failure
// (release checks).
func openWindows(t *testing.T, o sftp.Options) *sftp.Backend {
	t.Helper()
	unavailable := t.Skipf
	if os.Getenv("WEBSSH_LAB_WINDOWS_REQUIRED") == "1" {
		unavailable = t.Fatalf
	}
	l := lab(t)
	p := os.Getenv("WEBSSH_LAB_JSON")
	if p == "" {
		p = filepath.Join("..", "..", "..", "tests", "lab", "runtime", "lab.json")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var inv struct {
		Services struct {
			Windows *windowsLab `json:"windows"`
		} `json:"services"`
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		t.Fatal(err)
	}
	w := inv.Services.Windows
	if w == nil || w.SSH.Port == 0 {
		unavailable("the lab inventory lists no Windows SSH server")
		return nil
	}
	addr := net.JoinHostPort(w.Host, strconv.Itoa(w.SSH.Port))
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		unavailable("the Windows VM does not answer on %s (tests/lab/up.sh --windows): %v", addr, err)
		return nil
	}
	_ = conn.Close()
	pem, err := os.ReadFile(filepath.Join(l.RuntimeDir, w.SSH.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	policy, err := netpolicy.New(netpolicy.Config{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	var fps []string
	for _, fp := range w.SSH.Fingerprints {
		fps = append(fps, fp)
	}
	r := &rig{
		quick: &sftp.Quick{Dialer: &client.Dialer{
			Net: policy, HostKeys: hostkey.New(storetest.Open(t, hostkey.Schema()), logger), Keys: keySource{signer},
		}, Options: o},
		ix: &prompts{t: t, fps: map[string][]string{addr: fps}},
	}
	return r.open(t, client.Target{Hop: client.Hop{
		Host: w.Host, Port: w.SSH.Port, User: w.SSH.User, Auth: client.Auth{KeyID: "labadmin"},
	}})
}

func wantMode(t *testing.T, b *sftp.Backend, p string, perm uint32) {
	t.Helper()
	e, err := b.Stat(context.Background(), p, false)
	if err != nil || e.Mode&0o777 != perm {
		t.Fatalf("%s: mode %o %v, want %o", p, e.Mode&0o777, err, perm)
	}
}

// The write paths of the file manager against every SFTP server of the
// lab. Win32-OpenSSH answers FSTAT with 0666 (0444 read-only) whatever the
// permission bits are, and LSTAT reports them (#345); OpenSSH 9.2 is the
// legacy server. Run before every release with the Windows VM up:
//
//	WEBSSH_LAB_WINDOWS_REQUIRED=1 go test -tags lab -run TestLabWriteOperations -v ./internal/files/sftp
func TestLabWriteOperations(t *testing.T) {
	t.Run("windows", func(t *testing.T) {
		writeOperations(t, openWindows(t, sftp.Options{ChmodEnabled: true}), true)
	})
	t.Run("ssh-modern", func(t *testing.T) {
		r := newRig(t, sftp.Options{ChmodEnabled: true})
		writeOperations(t, r.open(t, r.modern(t)), false)
	})
	t.Run("ssh-legacy", func(t *testing.T) {
		r := newRig(t, sftp.Options{ChmodEnabled: true})
		s := lab(t).Services["ssh-legacy"]
		writeOperations(t, r.open(t, client.Target{Hop: client.Hop{
			Host: s.Host, Port: s.Port, User: "legacyuser", Legacy: true,
			Auth: client.Auth{Password: secret(t, "secrets/ssh-legacyuser")},
		}}), false)
	})
}

// writeOperations runs create_file, uploads, editor saves, rename and
// chmod. Windows keeps only the read-only attribute of the bits: 0400 and
// 0600 can be set, any other mode is refused after the attribute followed
// its owner write bit, and a read-only file cannot be replaced.
func writeOperations(t *testing.T, b *sftp.Backend, windows bool) {
	if !slices.Contains(b.Capabilities().Replace, files.StrategyAtomic) || !b.Capabilities().Ops.Has(files.CapChmod) {
		t.Fatalf("capabilities %+v, extensions %v", b.Capabilities(), b.Extensions())
	}
	dir := workdir(t, b)
	c := context.Background()

	// create_file: private, 0600.
	write(t, b, dir+"/new.txt", nil, files.WriteOptions{Exclusive: true, MaxBytes: 1, Private: true})
	wantMode(t, b, dir+"/new.txt", 0o600)

	// Upload of a new file and of a replacement, which keeps the mode.
	data := make([]byte, 1<<20+3)
	for i := range data {
		data[i] = byte(i)
	}
	write(t, b, dir+"/up.bin", data, files.WriteOptions{Exclusive: true})
	before, err := b.Stat(c, dir+"/up.bin", false)
	if err != nil {
		t.Fatal(err)
	}
	write(t, b, dir+"/up.bin", data[:10], files.WriteOptions{})
	if got := read(t, b, dir+"/up.bin"); !bytes.Equal(got, data[:10]) {
		t.Fatal("replacement differs")
	}
	wantMode(t, b, dir+"/up.bin", before.Mode&0o777)

	// Editor save, then a stale save.
	text := []byte("first\r\n")
	write(t, b, dir+"/edit.txt", text, files.WriteOptions{Exclusive: true})
	edited := []byte("second\r\n")
	write(t, b, dir+"/edit.txt", edited, files.WriteOptions{ExpectedRevision: files.Revision(text)})
	if got := read(t, b, dir+"/edit.txt"); !bytes.Equal(got, edited) {
		t.Fatalf("editor save %q", got)
	}
	_, err = b.Write(c, dir+"/edit.txt", bytes.NewReader(text), files.WriteOptions{
		ExpectedRevision: files.Revision(text), Size: int64(len(text)),
	})
	wantCode(t, err, fault.EditConflict)

	// Rename, and the conflict with an existing name.
	if err := b.Rename(c, dir+"/edit.txt", dir+"/renamed.txt"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, b, dir+"/renamed.txt"); !bytes.Equal(got, edited) {
		t.Fatalf("renamed %q", got)
	}
	wantCode(t, b.Rename(c, dir+"/renamed.txt", dir+"/up.bin"), fault.FileConflict)

	// chmod, also of an inspected object, and a stale one.
	if err := b.Chmod(c, dir+"/renamed.txt", 0o400); err != nil {
		t.Fatal(err)
	}
	wantMode(t, b, dir+"/renamed.txt", 0o400)
	e, err := b.Stat(c, dir+"/renamed.txt", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ChmodExpect(c, dir+"/renamed.txt", 0o600, e); err != nil {
		t.Fatal(err)
	}
	wantMode(t, b, dir+"/renamed.txt", 0o600)
	wantCode(t, b.ChmodExpect(c, dir+"/renamed.txt", 0o400, e), fault.MetadataChanged)
	if windows {
		wantCode(t, b.Chmod(c, dir+"/renamed.txt", 0o644), fault.ModeMismatch)
		wantMode(t, b, dir+"/renamed.txt", 0o600)
		// Windows takes the read-only attribute from the owner write bit
		// of the requested mode before the mismatch shows.
		wantCode(t, b.Chmod(c, dir+"/renamed.txt", 0o444), fault.ModeMismatch)
		wantMode(t, b, dir+"/renamed.txt", 0o400)
		wantCode(t, b.Chmod(c, dir+"/renamed.txt", 0o644), fault.ModeMismatch)
		wantMode(t, b, dir+"/renamed.txt", 0o600)
	} else {
		if err := b.Chmod(c, dir+"/renamed.txt", 0o644); err != nil {
			t.Fatal(err)
		}
		wantMode(t, b, dir+"/renamed.txt", 0o644)
	}

	// Replacements of a 0600 file keep 0600, the editor's too.
	write(t, b, dir+"/new.txt", []byte("secret\r\n"), files.WriteOptions{})
	wantMode(t, b, dir+"/new.txt", 0o600)
	write(t, b, dir+"/new.txt", []byte("edited\r\n"), files.WriteOptions{ExpectedRevision: files.Revision([]byte("secret\r\n"))})
	wantMode(t, b, dir+"/new.txt", 0o600)

	// A read-only file: Windows refuses to rename over it, and the
	// read-only staging file is removed again; elsewhere the replacement
	// keeps it read-only.
	if err := b.Chmod(c, dir+"/up.bin", 0o400); err != nil {
		t.Fatal(err)
	}
	_, err = b.Write(c, dir+"/up.bin", bytes.NewReader(data[:20]), files.WriteOptions{Size: 20})
	if windows {
		wantCode(t, err, fault.FilePermissionDenied)
	} else if err != nil {
		t.Fatal(err)
	}
	if left := b.Leftovers(); len(left) != 0 {
		t.Fatalf("leftovers %v", left)
	}
	wantMode(t, b, dir+"/up.bin", 0o400)
	if err := b.Chmod(c, dir+"/up.bin", 0o600); err != nil {
		t.Fatal(err)
	}

	// No staging file is left behind.
	l, err := b.OpenListing(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := l.Next(c, 100)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"new.txt", "renamed.txt", "up.bin"}) {
		t.Fatalf("directory %v", names)
	}
}
