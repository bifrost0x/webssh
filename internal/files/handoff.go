package files

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	json "encoding/json/v2"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/principal"
)

// Large answers of the editor and the image preview do not travel through
// the realtime connection, whose outbound queue stays bounded per
// connection (8 MiB): the answer is parked here and the page fetches it
// once over HTTP (GET /api/files/handoff/{token}). Parked answers are
// bounded per user and in total and expire unless fetched.
const (
	// DefaultHandoffInline is the largest answer sent inline.
	DefaultHandoffInline = 1 << 20
	// DefaultHandoffBudget bounds the bytes parked for all users.
	DefaultHandoffBudget = 128 << 20
	handoffTTL           = 60 * time.Second
	handoffsPerUser      = 4
)

// HandoffPath is the route that hands a parked answer out.
const HandoffPath = "GET /api/files/handoff/{token}"

type handoff struct {
	user    int64
	session string
	body    []byte
	expires time.Time
	timer   *time.Timer
	// taken is set once the answer is being written out; it stays counted
	// until the write returns.
	taken bool
}

type handoffs struct {
	inline, budget int64
	mu             sync.Mutex
	items          map[[32]byte]*handoff // by SHA-256 of the token
	used           int64
}

func newHandoffs(inline, budget int64) *handoffs {
	return &handoffs{inline: inline, budget: budget, items: map[[32]byte]*handoff{}}
}

var errHandoffBusy = fault.New(fault.Busy, "Too many large files are being opened. Try again shortly.")

// park keeps body for c's browser session and returns its token. Beyond
// the per-user bound the oldest answer of the user that is not yet being
// written out is dropped; answers being written out stay in the budget,
// and a full budget refuses with busy.
func (h *handoffs) park(c Caller, body []byte, now time.Time) (string, error) {
	var raw [32]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand)
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	key := sha256.Sum256([]byte(token))
	h.mu.Lock()
	defer h.mu.Unlock()
	mine := 0
	var oldest *[32]byte
	for k, it := range h.items {
		if it.user != c.P.UserID {
			continue
		}
		mine++
		if !it.taken && (oldest == nil || it.expires.Before(h.items[*oldest].expires)) {
			oldest = &k
		}
	}
	if mine >= handoffsPerUser && oldest != nil {
		h.dropLocked(*oldest)
	}
	if h.used+int64(len(body)) > h.budget {
		return "", errHandoffBusy
	}
	it := &handoff{user: c.P.UserID, session: c.P.SessionID, body: body, expires: now.Add(handoffTTL)}
	it.timer = time.AfterFunc(handoffTTL, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.items[key] == it && !it.taken {
			h.dropLocked(key)
		}
	})
	h.items[key] = it
	h.used += int64(len(body))
	return token, nil
}

func (h *handoffs) dropLocked(key [32]byte) {
	if it, ok := h.items[key]; ok {
		it.timer.Stop()
		h.used -= int64(len(it.body))
		delete(h.items, key)
	}
}

// take hands the answer out once, only to the browser session it was
// parked for. The answer stays counted until done runs, after it was
// written out.
func (h *handoffs) take(p principal.Principal, token string) (body []byte, done func(), ok bool) {
	key := sha256.Sum256([]byte(token))
	h.mu.Lock()
	defer h.mu.Unlock()
	it, ok := h.items[key]
	if !ok || it.taken || it.user != p.UserID || it.session != p.SessionID {
		return nil, nil, false
	}
	it.taken = true
	it.timer.Stop()
	return it.body, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.items[key] == it {
			h.dropLocked(key)
		}
	}, true
}

// revoke drops what was parked for a revoked session or user.
func (h *handoffs) revoke(rev principal.Revocation) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, it := range h.items {
		if it.user == rev.UserID && (rev.SessionID == "" || it.session == rev.SessionID) && !it.taken {
			h.dropLocked(k)
		}
	}
}

// offload returns v itself when its JSON is small, else the answer with
// only the correlation members and the handoff token (withToken).
func offload[T any](s *Service, c Caller, v *T, withToken func(token string) *T) (*T, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, fault.Wrap(fault.Internal, err, "")
	}
	if int64(len(body)) <= s.handoff.inline {
		return v, nil
	}
	token, err := s.handoff.park(c, body, s.opts.Now())
	if err != nil {
		return nil, err
	}
	return withToken(token), nil
}

// Revoke drops the parked answers of a revoked session.
func (s *Service) Revoke(rev principal.Revocation) { s.handoff.revoke(rev) }
