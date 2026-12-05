package transfer

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// Two sources reach the same server when their endpoints differ only in
// the case of the host name, a trailing dot, the form of the address or
// the case of an SMB share name. Other ports, shares and hosts differ.
func TestServerKeyOfOneServer(t *testing.T) {
	t.Parallel()
	sftp := func(e string) files.Descriptor { return files.Descriptor{Kind: files.KindSFTP, Endpoint: e} }
	smb := func(e string) files.Descriptor { return files.Descriptor{Kind: files.KindSMB, Endpoint: e} }
	for _, c := range []struct {
		a, b files.Descriptor
		same bool
	}{
		{sftp("Host.Example:22"), sftp("host.example:22"), true},
		{sftp("host.example.:22"), sftp("host.example:22"), true},
		{sftp("::ffff:192.0.2.1:22"), sftp("192.0.2.1:22"), true},
		{sftp("[2001:db8::1]:22"), sftp("2001:DB8:0::1:22"), true},
		{smb("NAS/Share"), smb("nas/share"), true},
		{smb("::ffff:192.0.2.1/data"), smb("192.0.2.1/DATA"), true},
		{sftp("host.example:22"), sftp("host.example:2222"), false},
		{sftp("host.example:22"), sftp("other.example:22"), false},
		{smb("nas/a"), smb("nas/b"), false},
		{files.Descriptor{Kind: files.KindLocal, Target: "local:a"}, files.Descriptor{Kind: files.KindLocal, Target: "local:A"}, false},
	} {
		if got := serverKey(c.a) == serverKey(c.b); got != c.same {
			t.Errorf("%+v and %+v: same server %v, want %v (%q, %q)", c.a, c.b, got, c.same, serverKey(c.a), serverKey(c.b))
		}
	}
}
