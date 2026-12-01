package automation

import (
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// A collection whose sign-in the host refuses, or whose host key is not
// trusted, fails the same way every time: repeating it every two minutes
// only piles up failed logins, which fail2ban, sshguard or pam_faillock
// may answer by locking out WebSSH or the account. Such an endpoint waits
// longer after each refusal (blockFirstDelay, doubled up to
// blockMaxDelay), the first refusal is audited once, and Runs shows the
// host as needing attention. A network failure is retried as before.
//
// The state is kept in memory only: the jobs database keeps the schema
// of 3.4.3. After a restart of WebSSH an endpoint is tried once at once.
const (
	blockFirstDelay = 10 * time.Minute
	blockMaxDelay   = 6 * time.Hour
)

// endpoint is a saved host as a job row records it.
type endpoint struct {
	userID     int64
	resourceID string
	host       string
	port       int64
	username   string
}

func rowEndpoint(r jobRow) endpoint {
	return endpoint{r.UserID, r.ResourceID, r.Host, r.Port, r.Username}
}

type collectBlock struct {
	reason   string
	failures int
	next     time.Time
}

type collectBlocks struct {
	mu sync.Mutex
	m  map[endpoint]*collectBlock
}

// due reports whether a collection may sign in to e at now.
func (b *collectBlocks) due(e endpoint, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.m[e]
	return x == nil || !now.Before(x.next)
}

// refused records a refused sign-in at now; it reports whether it is the
// first refusal of e since the last success.
func (b *collectBlocks) refused(e endpoint, reason string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[endpoint]*collectBlock{}
	}
	x := b.m[e]
	first := x == nil
	if first {
		x = &collectBlock{}
		b.m[e] = x
	}
	delay := blockFirstDelay
	for range min(x.failures, 8) {
		delay = min(2*delay, blockMaxDelay)
	}
	x.reason, x.failures, x.next = reason, x.failures+1, now.Add(delay)
	return first
}

// clear forgets e after a sign-in that worked.
func (b *collectBlocks) clear(e endpoint) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, e)
}

// reason is the reason of the last refusal of e, "" when none.
func (b *collectBlocks) reason(e endpoint) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if x := b.m[e]; x != nil {
		return x.reason
	}
	return ""
}

// refusal returns the target reason of a dial error that repeating does
// not fix: the host refused the sign-in, asked for an answer nobody can
// give, or its key is not trusted.
func refusal(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	if fault.Is(err, fault.InteractionRequired) {
		return "authentication_failed", true
	}
	switch r := connectionReason(err); r {
	case "authentication_failed", "host_key_required", "host_key_changed", "host_key_revoked", "key_unavailable":
		return r, true
	}
	return "", false
}

// noteDial records the outcome of a sign-in for a collection of e.
func (s *Service) noteDial(e endpoint, err error) {
	if err == nil {
		s.blocks.clear(e)
		return
	}
	reason, ok := refusal(err)
	if !ok {
		return
	}
	if s.blocks.refused(e, reason, s.o.Now()) {
		s.audit("AUTOMATION_JOB_COLLECTION_REFUSED", "user_id", e.userID, "reason", reason)
	}
}
