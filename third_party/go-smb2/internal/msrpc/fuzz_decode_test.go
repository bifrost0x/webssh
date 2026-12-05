package msrpc

import (
	"io"
	"testing"
)

// FuzzDecodeStubs feeds RPC response stubs from the SMB server to every
// stub decoder.
func FuzzDecodeStubs(f *testing.F) {
	f.Add([]byte{}, uint8(1))
	f.Add(make([]byte, 64), uint8(3))
	f.Fuzz(func(t *testing.T, stub []byte, n uint8) {
		expected := int(n % 8)
		_, _ = DecodeOpenPolicy2Response(stub)
		_ = DecodeClosePolicyResponse(stub)
		_, _, _ = DecodeGetUserNameResponse(stub)
		_, _ = DecodeLookupNames3Response(stub, expected)
		_, _ = DecodeLookupSidsResponse(stub, expected)
		_, _ = DecodeNetShareEnumAllResponse(stub)
		_, _ = DecodeNetShareEnumAllShareNames(stub)
		_ = ValidateBindAck(stub, 1)
	})
}

// FuzzReadStub reassembles fragmented responses read from the pipe.
func FuzzReadStub(f *testing.F) {
	f.Add([]byte{}, []byte{})
	f.Add(makeRPCResponseFragment(1, RPC_PACKET_FLAG_FIRST|RPC_PACKET_FLAG_LAST, []byte("stub")), []byte{})
	f.Add(makeRPCResponseFragment(1, RPC_PACKET_FLAG_FIRST, []byte("first-")),
		makeRPCResponseFragment(1, RPC_PACKET_FLAG_LAST, []byte("second")))
	f.Fuzz(func(t *testing.T, initial, rest []byte) {
		reader := func() func([]byte, int) (int, error) {
			off := 0
			return func(buf []byte, minimum int) (int, error) {
				n := copy(buf, rest[off:])
				off += n
				if n == 0 || n < minimum {
					return n, io.ErrUnexpectedEOF
				}
				return n, nil
			}
		}
		_, _ = ReadStub(initial, 1, 1<<16, reader())
		_, _ = ReadShareNames(initial, 1, 1<<16, reader())
	})
}
