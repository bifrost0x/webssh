package spnego

import "testing"

// FuzzDecodeNegToken feeds SPNEGO tokens from the SMB server to both
// decoders.
func FuzzDecodeNegToken(f *testing.F) {
	resp, err := EncodeNegTokenResp(1, nil, []byte("token"), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(resp)
	f.Add([]byte{0x60, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeNegTokenInit(data)
		_, _ = DecodeNegTokenResp(data)
	})
}
