package ntlm

import "testing"

// FuzzClientAuthenticate answers arbitrary server challenges; the
// challenge message comes from the SMB server and is untrusted.
func FuzzClientAuthenticate(f *testing.F) {
	srv := NewServer("target")
	srv.AddAccount("user", "password")
	c := &Client{User: "user", Password: "password", TargetSPN: "cifs/host"}
	nmsg, _ := c.Negotiate()
	cmsg, err := srv.Challenge(nmsg)
	if err == nil {
		f.Add(cmsg)
	}
	f.Add([]byte("NTLMSSP\x00\x02\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := &Client{User: "user", Password: "password", TargetSPN: "cifs/host"}
		if _, err := c.Negotiate(); err != nil {
			t.Fatal(err)
		}
		_, _ = c.Authenticate(data)
		_, _ = parseAvPairs(data)
	})
}
