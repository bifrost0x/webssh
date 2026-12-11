package main

import (
	"testing"

	"github.com/bifrost0x/webssh/internal/settings"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store/storetest"
)

// The global requirement applies to every connection; without it a
// target keeps its own per-host value.
func TestShellsApplyPostQuantumRequirement(t *testing.T) {
	db := storetest.Open(t, schemas()...)
	s := settings.New(db, settings.Environment{})
	l := legacyAlgorithmShells{settings: s}
	in := client.Target{Owner: 1, Hop: client.Hop{Host: "a"}, Jumps: []client.Hop{{Host: "j"}}}
	got, err := l.target(t.Context(), in)
	if err != nil || got.RequirePostQuantum {
		t.Fatalf("default: %+v %v", got, err)
	}
	in.RequirePostQuantum = true
	if got, _ := l.target(t.Context(), in); !got.RequirePostQuantum {
		t.Fatal("the per-host requirement was dropped")
	}
	in.RequirePostQuantum = false
	if _, err := s.UpdateAdmin(t.Context(), map[string]any{settings.SettingRequirePostQuantum: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.target(t.Context(), in); !got.RequirePostQuantum {
		t.Fatal("the global requirement was not applied")
	}
}
