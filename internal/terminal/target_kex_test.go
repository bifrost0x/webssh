package terminal

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// The key exchange of a gateway connection is the one to the gateway, not
// to the backend; reporting it would claim a protection the backend hop may
// lack. The reported case is covered by the lab test.
func TestKeyExchangeNotReportedForRelay(t *testing.T) {
	info := protocol.SessionInfo{SessionID: "s"}
	relay := client.Target{Variant: &client.Variant{Relay: true}}
	if got := withKeyExchange(info, relay, connHost{c: &client.Conn{}}); got.KeyExchange != "" || got.PostQuantum {
		t.Fatalf("relay reported %+v", got)
	}
	if got := withKeyExchange(info, client.Target{}, &fakeHost{}); got.KeyExchange != "" || got.PostQuantum {
		t.Fatalf("test double reported %+v", got)
	}
	if got := withKeyExchange(info, client.Target{}, nil); got != info {
		t.Fatalf("nil host changed info: %+v", got)
	}
}
