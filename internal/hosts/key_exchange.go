package hosts

import (
	"context"
	"encoding/json/jsontext"
	"log/slog"
	"regexp"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/client"
)

// keyExchangeField is the member of a saved host that holds the key
// exchange of its last connection:
//
//	{"method": "...", "post_quantum": false, "server_version": "SSH-2.0-...", "checked_at": 1765400000.5}
//
// method is the exchange negotiated with the target, post_quantum whether
// every hop, jump hosts included, negotiated a hybrid post-quantum one.
// Like runs_webssh it has no column and lives in legacy_extra, so the
// hosts schema stays at the version the previous release knows and that
// release keeps the member through its own edits.
const keyExchangeField = "key_exchange"

// KeyExchangeRefresh is how long an unchanged key exchange is not written
// again; a change is written at once.
const KeyExchangeRefresh = 24 * time.Hour

// maxKeyExchange bounds the stored method name.
const maxKeyExchange = 64

// KeyExchangeConn is what the recorder reads from an authenticated
// connection; *client.Conn provides it.
type KeyExchangeConn interface {
	KeyExchange() string
	PostQuantum() bool
	ServerVersion() string
}

// KeyExchange is the key exchange of one connection to a saved host.
type KeyExchange struct {
	Method        string
	PostQuantum   bool
	ServerVersion string
	CheckedAt     time.Time
}

// KeyExchangeRecorder stores, per saved host, the key exchange of the
// last connection to it: terminal, file transfer and automation all dial
// through the one client.Dialer, whose Connected hook calls Connected.
// The write runs in the background and never touches the connection; a
// failure is logged. Each user has at most one writer, which writes that
// user's pending hosts one after another, so a burst of connections (an
// automation run over many hosts) is recorded in full without one write
// per connection running at once. A host connected again before its write
// keeps only the newest result.
type KeyExchangeRecorder struct {
	Hosts *Service
	Log   *slog.Logger
	now   func() time.Time

	mu      sync.Mutex
	pending map[int64]map[string]pendingKeyExchange
	// closed refuses new results; abandoned, set when Shutdown gives up
	// waiting, also drops the queued ones and ends the running write.
	closed, abandoned bool
	stop              context.CancelFunc
	stopped           context.Context
	wg                sync.WaitGroup
}

type pendingKeyExchange struct {
	login Login
	kx    KeyExchange
}

// maxPendingKeyExchanges bounds the hosts of one user waiting for their
// write; more are not recorded until the writer catches up.
const maxPendingKeyExchanges = 4096

// keyExchangeTimeout bounds one write.
const keyExchangeTimeout = 10 * time.Second

func (k *KeyExchangeRecorder) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

func (k *KeyExchangeRecorder) logger() *slog.Logger {
	if k.Log != nil {
		return k.Log
	}
	return slog.Default()
}

// Connected records the key exchange of conn for the saved host of t.
// Connections without a saved host have nowhere to keep it. An SSH
// gateway is left out: its exchange says nothing about the gateway's own
// connection onward.
func (k *KeyExchangeRecorder) Connected(t client.Target, conn KeyExchangeConn) {
	if k == nil || k.Hosts == nil || conn == nil || t.Owner <= 0 || t.Display.ProfileID == "" ||
		t.Variant != nil && t.Variant.Relay {
		return
	}
	method := conn.KeyExchange()
	if method == "" {
		return
	}
	kx := KeyExchange{Method: method, PostQuantum: conn.PostQuantum(), ServerVersion: conn.ServerVersion(), CheckedAt: k.clock()}
	owner, id := t.Owner, t.Display.ProfileID
	w := pendingKeyExchange{login: LoginOf(t), kx: kx}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return
	}
	if k.pending == nil {
		k.pending = map[int64]map[string]pendingKeyExchange{}
		k.stopped, k.stop = context.WithCancel(context.Background())
	}
	queue, running := k.pending[owner]
	if !running {
		queue = map[string]pendingKeyExchange{}
		k.pending[owner] = queue
		k.wg.Add(1)
		go k.write(owner)
	}
	if _, has := queue[id]; !has && len(queue) >= maxPendingKeyExchanges {
		return
	}
	queue[id] = w
}

// write stores the pending key exchanges of owner until none is left.
// The user's entry in pending exists exactly while write runs.
func (k *KeyExchangeRecorder) write(owner int64) {
	defer k.wg.Done()
	for {
		k.mu.Lock()
		queue := k.pending[owner]
		if len(queue) == 0 || k.abandoned {
			delete(k.pending, owner)
			k.mu.Unlock()
			return
		}
		k.pending[owner] = map[string]pendingKeyExchange{}
		stopped := k.stopped
		k.mu.Unlock()
		for id, w := range queue {
			k.mu.Lock()
			abandoned := k.abandoned
			k.mu.Unlock()
			if abandoned {
				break
			}
			ctx, cancel := context.WithTimeout(stopped, keyExchangeTimeout)
			_, err := k.Hosts.RecordKeyExchange(ctx, owner, id, w.login, w.kx)
			cancel()
			switch {
			case err == nil:
			case stopped.Err() != nil:
				// Shutdown gave up waiting and ended the write.
				k.logger().Debug("key exchange of a saved host not stored", "profile_id", id, "error", err)
			case isQuota(err):
				// A full host store stays full until the user frees room;
				// the record is not worth a warning on every connection.
				k.logger().Debug("key exchange of a saved host not stored", "profile_id", id, "error", err)
			default:
				k.logger().Warn("key exchange of a saved host not stored", "profile_id", id, "error", err)
			}
		}
	}
}

// Shutdown refuses new results and waits until the queued ones are
// written. When ctx ends first, the rest is dropped after the write in
// progress.
func (k *KeyExchangeRecorder) Shutdown(ctx context.Context) error {
	k.mu.Lock()
	k.closed = true
	k.mu.Unlock()
	done := make(chan struct{})
	go func() { k.wg.Wait(); close(done) }()
	select {
	case <-done:
		k.mu.Lock()
		if k.stop != nil {
			k.stop()
		}
		k.mu.Unlock()
		return nil
	case <-ctx.Done():
		k.mu.Lock()
		k.abandoned = true
		if k.stop != nil {
			k.stop()
		}
		k.mu.Unlock()
		return ctx.Err()
	}
}

// RecordKeyExchange stores kx on the saved host id of owner if it still
// has the login ep. An unchanged exchange is written again only after
// KeyExchangeRefresh, so most connections only read. changed reports
// whether the host was written.
func (s *Service) RecordKeyExchange(ctx context.Context, owner int64, id string, ep Login, kx KeyExchange) (changed bool, err error) {
	value, ok := kx.encode()
	if !ok {
		return false, nil
	}
	r, err := s.profile(ctx, owner, id, ep)
	if err != nil || r == nil || !keyExchangeDue(r, kx) {
		return false, err
	}
	_, _, changed, err = s.changeProfile(ctx, owner, id, ep, func(r *record) bool {
		if !keyExchangeDue(r, kx) {
			return false
		}
		r.set(keyExchangeField, value)
		return true
	}, keyExchangeField)
	return changed, err
}

// keyExchangeDue reports whether the method or the post-quantum status of kx
// differ from what r holds, or what r holds is older than KeyExchangeRefresh.
func keyExchangeDue(r *record, kx KeyExchange) bool {
	v, ok := r.get(keyExchangeField)
	if !ok {
		return true
	}
	stored, ok := parseKeyExchange(v)
	if !ok {
		return true
	}
	// The server version alone is not a reason to write at once: a server
	// that changes it on every connection would rewrite the user's hosts
	// each time. It is updated with the daily refresh.
	clean := kx.clean()
	return stored.Method != clean.Method || stored.PostQuantum != clean.PostQuantum ||
		kx.CheckedAt.Sub(stored.CheckedAt) >= KeyExchangeRefresh || stored.CheckedAt.After(kx.CheckedAt)
}

// printableASCII keeps the printable ASCII of s, at most limit bytes. The
// identification line is remote input; nothing else reaches the store.
func printableASCII(s string, limit int) string {
	b := make([]byte, 0, min(len(s), limit))
	for i := 0; i < len(s) && len(b) < limit; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b = append(b, c)
		}
	}
	return string(b)
}

// clean bounds the texts of kx. Of the identification line only the
// protocol and software version are kept ("SSH-2.0-OpenSSH_9.6p1"), and only
// in the conservative form the refusal of a required post-quantum exchange
// also uses; anything else, the comment after it included, is server text
// that the administrators' report must not show, and is dropped.
func (kx KeyExchange) clean() KeyExchange {
	kx.Method = printableASCII(kx.Method, maxKeyExchange)
	kx.ServerVersion = softwareVersion.FindString(kx.ServerVersion)
	return kx
}

// softwareVersion is the protocol and software version at the start of an
// SSH identification line (RFC 4253, section 4.2).
var softwareVersion = regexp.MustCompile(`^SSH-[0-9.]{1,8}-[A-Za-z0-9._+-]{1,64}`)

func (kx KeyExchange) encode() (jsontext.Value, bool) {
	kx = kx.clean()
	if kx.Method == "" {
		return nil, false
	}
	var r record
	r.set("method", jsonString(kx.Method))
	r.set("post_quantum", jsonBool(kx.PostQuantum))
	r.set("server_version", jsonString(kx.ServerVersion))
	r.set("checked_at", stamp(kx.CheckedAt))
	return r.encode(), true
}

// parseKeyExchange reads a stored key exchange; ok is false for anything
// that is not one.
func parseKeyExchange(v jsontext.Value) (KeyExchange, bool) {
	if v.Kind() != '{' {
		return KeyExchange{}, false
	}
	r, err := parseRecord(v)
	if err != nil {
		return KeyExchange{}, false
	}
	method, ok := r.str("method")
	if !ok || method == "" || printableASCII(method, maxKeyExchange) != method {
		return KeyExchange{}, false
	}
	pq, _ := r.get("post_quantum")
	version, ok := r.str("server_version")
	if !isBool(pq) || !ok || version != "" && softwareVersion.FindString(version) != version {
		return KeyExchange{}, false
	}
	checked, _ := r.get("checked_at")
	at, ok := number(checked)
	if !ok || at < 0 {
		return KeyExchange{}, false
	}
	return KeyExchange{Method: method, PostQuantum: string(pq) == "true", ServerVersion: version,
		CheckedAt: time.UnixMicro(int64(at * 1e6))}, true
}
