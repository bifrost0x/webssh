package sftp

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
)

func TestMetaBudgetSkipsDotEntries(t *testing.T) {
	m := &metaBudget{maxMembers: 2, maxBytes: 1 << 20}
	for _, name := range []string{".", "..", "a", "b"} {
		if err := m.charge(nameEntry{name: name}); err != nil {
			t.Fatalf("%q within the limit: %v", name, err)
		}
	}
	if err := m.charge(nameEntry{name: "c"}); !fault.Is(err, fault.LimitExceeded) {
		t.Fatalf("member over the limit: %v", err)
	}
}

func TestMetaBudgetChargesDotBytes(t *testing.T) {
	m := &metaBudget{maxMembers: 10, maxBytes: 129}
	if err := m.charge(nameEntry{name: "."}); err != nil {
		t.Fatal(err)
	}
	if err := m.charge(nameEntry{name: ".."}); !fault.Is(err, fault.LimitExceeded) {
		t.Fatalf("metadata over the limit: %v", err)
	}
}
