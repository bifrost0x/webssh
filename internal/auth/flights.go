package auth

import (
	"container/list"
	"crypto/sha256"
	"crypto/subtle"
	"strconv"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// Bounds of the flight store. A browser keeps at most
// MaxFlightsPerBinding redirects in progress (oidc_service.py
// _MAX_STATES_PER_BINDING) and a source at most maxFlightsPerSource; the
// oldest is removed. Sign-in starts and the link and step-up flights of
// signed-in accounts have separate pools of maxFlights and
// maxAccountFlights, so unauthenticated starts never block an account.
// When a pool is full, the oldest flight of the source holding the most
// flights in it is removed: a flood from many addresses pushes out its
// own flights first, and other browsers keep theirs and can still start.
// When every source holds one flight, the oldest flight of the pool is
// removed, so a start lasts at least until a pool's worth of newer starts
// has arrived.
const (
	MaxFlightsPerBinding = 8
	maxFlightsPerSource  = 16
	maxFlights           = 4096
	maxAccountFlights    = 4096
	// flightSourcePrefix groups IPv6 sources by /64, the usual
	// allocation of one subscriber, whatever RATELIMIT_IPV6_PREFIX says.
	flightSourcePrefix = 64
)

// Flights holds the redirect flights of the external providers, and in
// its own instance the passkey sign-ins without a user name, in memory, keyed by a digest of the state and bound to the browser
// binding. A flight is taken exactly once. The store needs no table: a
// flight lives five minutes and holds a nonce and a PKCE verifier that
// should not outlive the process; a restart only makes running redirects
// start again. Every operation costs O(1) apart from the expiry sweep,
// which removes what it visits, so a flood of starts cannot hold the
// lock for long.
type Flights struct {
	Now func() time.Time

	mu       sync.Mutex
	m        map[[32]byte]*storedFlight
	bindings map[[32]byte]*list.List
	pools    [2]flightPool // sign-in starts, account flights
}

type storedFlight struct {
	key     [32]byte
	binding [32]byte
	// source is the client source of a sign-in start, or the account of
	// a link or step-up flight (account set).
	source  string
	account bool
	flight  Flight
	expires time.Time

	inPool, inSource, inBinding *list.Element
}

func (s *Flights) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func digest(v string) [32]byte { return sha256.Sum256([]byte(v)) }

var (
	errFlight = fault.New(fault.AuthFailed, "")
)

// Put stores f for the browser binding until f.IssuedAt plus FlightTTL.
// address is the client address of the start; flights with a UserID count
// against the account instead. A browser without binding cannot start a
// redirect.
func (s *Flights) Put(binding, address string, f Flight) error {
	if binding == "" || f.State == "" || len(f.State) > maxCallbackField {
		return fault.New(fault.InvalidRequest, "")
	}
	account := f.UserID != 0
	source := "addr:" + SourceBucket(address, flightSourcePrefix)
	limit := maxFlights
	if account {
		source, limit = "user:"+strconv.FormatInt(f.UserID, 10), maxAccountFlights
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[[32]byte]*storedFlight{}
		s.bindings = map[[32]byte]*list.List{}
	}
	for i := range s.pools {
		for v := s.pools[i].oldest(); v != nil && !now.Before(v.expires); v = s.pools[i].oldest() {
			s.remove(v)
		}
	}
	key, b := digest(f.State), digest(binding)
	if v := s.m[key]; v != nil {
		s.remove(v)
	}
	for l := s.bindings[b]; l != nil && l.Len() >= MaxFlightsPerBinding; l = s.bindings[b] {
		s.remove(l.Front().Value.(*storedFlight))
	}
	pool := s.pool(account)
	for v := pool.oldestOf(source); v != nil && pool.count(source) >= maxFlightsPerSource; v = pool.oldestOf(source) {
		s.remove(v)
	}
	if pool.len() >= limit {
		s.remove(pool.toEvict())
	}
	v := &storedFlight{key: key, binding: b, source: source, account: account, flight: f, expires: f.IssuedAt.Add(FlightTTL)}
	s.m[key] = v
	l := s.bindings[b]
	if l == nil {
		l = list.New()
		s.bindings[b] = l
	}
	v.inBinding = l.PushBack(v)
	pool.add(v)
	return nil
}

func (s *Flights) pool(account bool) *flightPool {
	if account {
		return &s.pools[1]
	}
	return &s.pools[0]
}

// remove deletes v from the store and every index.
func (s *Flights) remove(v *storedFlight) {
	delete(s.m, v.key)
	if l := s.bindings[v.binding]; l != nil {
		l.Remove(v.inBinding)
		if l.Len() == 0 {
			delete(s.bindings, v.binding)
		}
	}
	s.pool(v.account).drop(v)
}

// Take returns and removes the flight of state for the browser binding.
// A flight of another browser is neither returned nor removed; an expired
// one is removed and refused. Every refusal is fault.AuthFailed.
func (s *Flights) Take(binding, state string) (Flight, error) {
	if binding == "" || state == "" || len(state) > maxCallbackField {
		return Flight{}, errFlight
	}
	key, b := digest(state), digest(binding)
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	if !ok || subtle.ConstantTimeCompare(v.binding[:], b[:]) != 1 {
		return Flight{}, errFlight
	}
	s.remove(v)
	if !s.now().Before(v.expires) {
		return Flight{}, errFlight
	}
	return v.flight, nil
}

// Drop removes the flight of state for the binding, for a redirect that
// could not be started.
func (s *Flights) Drop(binding, state string) {
	key, b := digest(state), digest(binding)
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[key]; ok && v.binding == b {
		s.remove(v)
	}
}
