package httpapi

import (
	"net/http"
	"sync"
	"testing"

	"github.com/bifrost0x/webssh/internal/fault"
)

// gateRecorder admits or refuses and records whether an admission was
// held while the handler ran.
type gateRecorder struct {
	mu       sync.Mutex
	refuse   error
	active   int
	entered  []int64
	released int
}

func (g *gateRecorder) Enter(userID int64) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refuse != nil {
		return nil, g.refuse
	}
	g.active++
	g.entered = append(g.entered, userID)
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.active--
		g.released++
	}, nil
}

// Every unsafe request of a signed-in account holds an admission while
// its handler runs; reads and anonymous requests do not, and a refused
// admission answers before the handler.
func TestUnsafeRequestsHoldADataAdmission(t *testing.T) {
	g := &gateRecorder{}
	e := newEdge(t, func(o *Options) { o.DataAccess = g })
	var heldDuring bool
	ran := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		ran++
		heldDuring = g.active == 1
		g.mu.Unlock()
		echo(w, r)
	}
	e.h.Mux().HandleFunc("POST /api/account/preferences", handler)
	e.h.Mux().HandleFunc("GET /api/account/sessions", handler)
	binding, token := e.csrf(alice.SessionID)
	post := func() int {
		return e.do(req{method: http.MethodPost, target: "/api/account/preferences", body: `{}`, token: "tok-alice", binding: binding,
			headers: map[string]string{"X-CSRFToken": token, "Content-Type": "application/json"}}).Code
	}
	if code := post(); code != http.StatusOK || !heldDuring {
		t.Fatalf("post: %d held=%v", code, heldDuring)
	}
	if len(g.entered) != 1 || g.entered[0] != alice.UserID || g.released != 1 {
		t.Fatalf("admissions %v released %d", g.entered, g.released)
	}
	if w := e.do(req{target: "/api/account/sessions", token: "tok-alice"}); w.Code != http.StatusOK || len(g.entered) != 1 {
		t.Fatalf("read: %d admissions %v", w.Code, g.entered)
	}
	g.refuse = fault.New(fault.Unavailable, "Account data is temporarily unavailable; retry the operation.")
	before := ran
	if code := post(); code != http.StatusServiceUnavailable || ran != before {
		t.Fatalf("refused admission: %d, handler ran %d times", code, ran-before)
	}
}
