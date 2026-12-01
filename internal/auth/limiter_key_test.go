package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The per-name limiter buckets must not hold a plain hash of the name: a
// memory image would otherwise give away recently tried names.
func TestUsernameLimiterKeyIsKeyed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, false)
	b := e.browser()
	b.do("POST", "/login", creds("Alice", "wrong"))
	plain := sha256.Sum256([]byte("alice"))
	leak := hex.EncodeToString(plain[:16])
	e.flow.Limiter.mu.Lock()
	defer e.flow.Limiter.mu.Unlock()
	found := false
	for _, p := range []pool{e.flow.Limiter.sources, e.flow.Limiter.accounts} {
		for key := range p.buckets {
			if strings.Contains(key, leak) {
				t.Fatalf("limiter key carries the unkeyed name digest: %q", key)
			}
			if strings.Contains(key, ":username:"+e.flow.usernameKey(" ALICE ")) {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("no per-name bucket recorded under the keyed digest")
	}
}
