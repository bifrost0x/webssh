package auth

import (
	"fmt"
	"strconv"
	"testing"
	"time"
)

// A flood of unauthenticated starts from many addresses (each start with a
// fresh binding) must neither refuse nor push out the sign-in start of a
// browser elsewhere, nor block link and step-up flights of signed-in
// accounts.
func TestFlightsFloodKeepsOtherSourcesAndAccounts(t *testing.T) {
	now := time.Now().UTC()
	s := &Flights{Now: func() time.Time { return now }}
	put := func(binding, source string, f Flight) error { return s.Put(binding, source, f) }
	for i := range 2 * maxFlights {
		// 512 addresses of one IPv6 /56, many starts each.
		src := fmt.Sprintf("2001:db8:0:%x::%x", i%256, i)
		if err := put("attacker-"+strconv.Itoa(i), src, NewFlight(ProviderOIDC, PurposeSignIn, now)); err != nil {
			t.Fatalf("start %d refused: %v", i, err)
		}
	}
	pending := NewFlight(ProviderOIDC, PurposeSignIn, now)
	if err := put("pending", "192.0.2.10", pending); err != nil {
		t.Fatalf("pending start refused: %v", err)
	}
	stepUp := NewFlight(ProviderOIDC, PurposeStepUp, now)
	stepUp.UserID, stepUp.SessionID = 1, "s1"
	if err := put("admin", "192.0.2.11", stepUp); err != nil {
		t.Fatalf("step-up start refused: %v", err)
	}
	for i := range maxFlights {
		src := fmt.Sprintf("2001:db8:0:%x::%x", i%256, i+7)
		_ = put("attacker2-"+strconv.Itoa(i), src, NewFlight(ProviderOIDC, PurposeSignIn, now))
	}
	if _, err := s.Take("pending", pending.State); err != nil {
		t.Fatalf("pending flight pushed out: %v", err)
	}
	if _, err := s.Take("admin", stepUp.State); err != nil {
		t.Fatalf("step-up flight pushed out: %v", err)
	}
	if len(s.m) > maxFlights+maxAccountFlights {
		t.Fatalf("%d flights stored", len(s.m))
	}
}

// One source keeps at most maxFlightsPerSource flights; its oldest gives
// way, flights of other sources stay.
func TestFlightsPerSourceQuota(t *testing.T) {
	now := time.Now().UTC()
	s := &Flights{Now: func() time.Time { return now }}
	other := NewFlight(ProviderOIDC, PurposeSignIn, now)
	if err := s.Put("other", "198.51.100.1", other); err != nil {
		t.Fatal(err)
	}
	var first Flight
	for i := range maxFlightsPerSource + 5 {
		f := NewFlight(ProviderOIDC, PurposeSignIn, now)
		if i == 0 {
			first = f
		}
		// Addresses of one /64 are one source.
		if err := s.Put("b"+strconv.Itoa(i), fmt.Sprintf("2001:db8:1:2::%x", i+1), f); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.m); n != maxFlightsPerSource+1 {
		t.Fatalf("%d flights stored", n)
	}
	if _, err := s.Take("b0", first.State); err == nil {
		t.Fatal("oldest flight of the full source kept")
	}
	if _, err := s.Take("other", other.State); err != nil {
		t.Fatal(err)
	}
}

// A flood spread over many IPv6 /64 sources with one start each holds no
// source larger than any other. The full pool then removes flights in the order
// the flights arrived, so a start survives until a pool's worth of newer
// starts has arrived, never at random.
func TestFlightsFloodOneStartPerSourceEvictsOldestFirst(t *testing.T) {
	now := time.Now().UTC()
	s := &Flights{Now: func() time.Time { return now }}
	flood := func(prefix string, n int) {
		t.Helper()
		for i := range n {
			src := fmt.Sprintf("2001:db8:%s:%x::1", prefix, i)
			if err := s.Put(prefix+"-"+strconv.Itoa(i), src, NewFlight(ProviderOIDC, PurposeSignIn, now)); err != nil {
				t.Fatalf("start %d refused: %v", i, err)
			}
		}
	}
	flood("1", maxFlights)
	pending := NewFlight(ProviderOIDC, PurposeSignIn, now)
	if err := s.Put("pending", "192.0.2.10", pending); err != nil {
		t.Fatal(err)
	}
	flood("2", maxFlights-1)
	if _, err := s.Take("pending", pending.State); err != nil {
		t.Fatalf("pending flight pushed out before %d newer starts: %v", maxFlights, err)
	}
	if err := s.Put("pending", "192.0.2.10", pending); err != nil {
		t.Fatal(err)
	}
	flood("3", maxFlights)
	if _, err := s.Take("pending", pending.State); err == nil {
		t.Fatal("the oldest flight of a full pool was kept")
	}
	if n := len(s.m); n != maxFlights {
		t.Fatalf("%d flights stored", n)
	}
}

// BenchmarkFlightsPutFullPool measures one unauthenticated start once the
// sign-in pool is full; Put holds the store's mutex for all of it, and
// every callback waits on the same mutex.
func BenchmarkFlightsPutFullPool(b *testing.B) {
	now := time.Now().UTC()
	s := &Flights{Now: func() time.Time { return now }}
	for i := range maxFlights {
		_ = s.Put("fill-"+strconv.Itoa(i), fmt.Sprintf("2001:db8:1:%x::1", i), NewFlight(ProviderOIDC, PurposeSignIn, now))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = s.Put("b-"+strconv.Itoa(i), fmt.Sprintf("2001:db8:2:%x::1", i), NewFlight(ProviderOIDC, PurposeSignIn, now))
	}
}

// The indexes of the store stay consistent with its flights through
// starts, takes, drops and expiry, and every bound holds.
func TestFlightsIndexesStayConsistent(t *testing.T) {
	now := time.Now().UTC()
	s := &Flights{Now: func() time.Time { return now }}
	var states []string
	var bindings []string
	for i := range 3 * maxFlights {
		f := NewFlight(ProviderOIDC, PurposeSignIn, now)
		if i%7 == 0 {
			f.UserID = int64(i%5 + 1)
		}
		binding := "b" + strconv.Itoa(i%600)
		if err := s.Put(binding, fmt.Sprintf("10.%d.%d.1", i%40, i%3), f); err != nil {
			t.Fatal(err)
		}
		states, bindings = append(states, f.State), append(bindings, binding)
		switch i % 11 {
		case 3:
			_, _ = s.Take(bindings[i/2], states[i/2])
		case 5:
			s.Drop(bindings[i/3], states[i/3])
		case 9:
			now = now.Add(FlightTTL / 50)
		}
	}
	total := 0
	for _, p := range s.pools {
		total += p.len()
		held := 0
		for src, l := range p.sources {
			if l.Len() > maxFlightsPerSource {
				t.Fatalf("source %s holds %d", src, l.Len())
			}
			if _, ok := p.bySize[l.Len()][src]; !ok {
				t.Fatalf("source %s not under its size", src)
			}
			held += l.Len()
		}
		if held != p.len() {
			t.Fatalf("sources hold %d of %d flights", held, p.len())
		}
	}
	perBinding := 0
	for _, l := range s.bindings {
		if l.Len() > MaxFlightsPerBinding {
			t.Fatalf("binding holds %d", l.Len())
		}
		perBinding += l.Len()
	}
	if total != len(s.m) || perBinding != len(s.m) {
		t.Fatalf("pools %d, bindings %d, flights %d", total, perBinding, len(s.m))
	}
}
