package transfer

import (
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/files"
)

// Two sources reach the same server when they use one account and their
// endpoints differ only in the case of the host name, a trailing dot, the
// form of the address or the case of an SMB share name. Other ports,
// shares, hosts and accounts differ: two accounts of one host can see
// different trees (a chroot, an SMB [homes] share).
func TestServerKeyOfOneServer(t *testing.T) {
	t.Parallel()
	as := func(kind files.Kind, user, e string) files.Descriptor {
		sep := ":"
		if kind == files.KindSMB {
			sep = "/"
		}
		host, rest, _ := strings.Cut(e, sep)
		if i := strings.LastIndex(e, sep); kind == files.KindSFTP && i > 0 {
			host, rest = e[:i], e[i+1:]
		}
		return files.Descriptor{Kind: kind, Endpoint: e, Target: user + "@" + host + sep + rest}
	}
	sftp := func(e string) files.Descriptor { return as(files.KindSFTP, "alice", e) }
	smb := func(e string) files.Descriptor { return as(files.KindSMB, "alice", e) }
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
		{as(files.KindSFTP, "alice", "host.example:22"), as(files.KindSFTP, "bob", "host.example:22"), false},
		{as(files.KindSFTP, "alice", "host.example:22"), as(files.KindSFTP, "Alice", "host.example:22"), false},
		{as(files.KindSMB, "alice", "nas/homes"), as(files.KindSMB, "bob", "nas/homes"), false},
		{as(files.KindSMB, "DOMAIN\\Alice", "nas/data"), as(files.KindSMB, "domain\\alice", "nas/data"), true},
		{files.Descriptor{Kind: files.KindLocal, Target: "local:a"}, files.Descriptor{Kind: files.KindLocal, Target: "local:A"}, false},
	} {
		if got := serverKey(c.a) == serverKey(c.b); got != c.same {
			t.Errorf("%+v and %+v: same server %v, want %v (%q, %q)", c.a, c.b, got, c.same, serverKey(c.a), serverKey(c.b))
		}
	}
}
