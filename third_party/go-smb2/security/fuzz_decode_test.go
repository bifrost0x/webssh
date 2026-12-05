package security

import (
	"bytes"
	"testing"
)

// FuzzDecodeDescriptor feeds server-supplied security descriptors to the
// decoder. A descriptor that decodes must encode again, render as SDDL
// and decode from its own encoding to the same bytes.
func FuzzDecodeDescriptor(f *testing.F) {
	seed, err := (&Descriptor{
		Owner: &SID{Revision: 1, IdentifierAuthority: 5, SubAuthority: []uint32{21, 1, 2, 3, 500}},
		Group: &SID{Revision: 1, IdentifierAuthority: 5, SubAuthority: []uint32{32, 544}},
	}).Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := DecodeDescriptor(data)
		if err != nil {
			return
		}
		_ = d.String()
		if d.Information() == 0 {
			return // Encode refuses an empty descriptor by design
		}
		enc, err := d.Encode()
		if err != nil {
			t.Fatalf("decoded descriptor does not encode: %v", err)
		}
		d2, err := DecodeDescriptor(enc)
		if err != nil {
			t.Fatalf("re-encoded descriptor does not decode: %v", err)
		}
		enc2, err := d2.Encode()
		if err != nil || !bytes.Equal(enc, enc2) {
			t.Fatalf("encoding not stable: %v", err)
		}
	})
}
