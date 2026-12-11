package hosts

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json/jsontext"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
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

// Bounds of the stored texts. The SSH identification line may be 255
// bytes (RFC 4253); the report needs its start.
const (
	maxServerVersion = 128
	maxKeyExchange   = 64
)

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
// failure is logged. At most MaxActive writes run at once; a connection
// that finds them all busy is not recorded, the next one is.
type KeyExchangeRecorder struct {
	Hosts     *Service
	Log       *slog.Logger
	MaxActive int
	now       func() time.Time

	mu     sync.Mutex
	active int
	closed bool
	wg     sync.WaitGroup
}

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
	limit := k.MaxActive
	if limit <= 0 {
		limit = DefaultMaxActive
	}
	k.mu.Lock()
	if k.closed || k.active >= limit {
		k.mu.Unlock()
		return
	}
	k.active++
	k.wg.Add(1)
	k.mu.Unlock()
	owner, id, login := t.Owner, t.Display.ProfileID, LoginOf(t)
	go func() {
		defer func() {
			k.mu.Lock()
			k.active--
			k.mu.Unlock()
			k.wg.Done()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), keyExchangeTimeout)
		defer cancel()
		_, err := k.Hosts.RecordKeyExchange(ctx, owner, id, login, kx)
		switch {
		case err == nil:
		case isQuota(err):
			// A full host store stays full until the user frees room;
			// the record is not worth a warning on every connection.
			k.logger().Debug("key exchange of a saved host not stored", "profile_id", id, "error", err)
		default:
			k.logger().Warn("key exchange of a saved host not stored", "profile_id", id, "error", err)
		}
	}()
}

// Shutdown stops new writes and waits for the running ones.
func (k *KeyExchangeRecorder) Shutdown(ctx context.Context) error {
	k.mu.Lock()
	k.closed = true
	k.mu.Unlock()
	done := make(chan struct{})
	go func() { k.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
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
	_, _, changed, err = s.updateProfile(ctx, owner, id, ep, func(r *record) bool {
		if !keyExchangeDue(r, kx) {
			return false
		}
		r.set(keyExchangeField, value)
		return true
	})
	return changed, err
}

// keyExchangeDue reports whether kx differs from what r holds or what r
// holds is older than KeyExchangeRefresh.
func keyExchangeDue(r *record, kx KeyExchange) bool {
	v, ok := r.get(keyExchangeField)
	if !ok {
		return true
	}
	stored, ok := parseKeyExchange(v)
	if !ok {
		return true
	}
	clean := kx.clean()
	return stored.Method != clean.Method || stored.PostQuantum != clean.PostQuantum ||
		stored.ServerVersion != clean.ServerVersion || kx.CheckedAt.Sub(stored.CheckedAt) >= KeyExchangeRefresh ||
		stored.CheckedAt.After(kx.CheckedAt)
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

func (kx KeyExchange) clean() KeyExchange {
	kx.Method = printableASCII(kx.Method, maxKeyExchange)
	kx.ServerVersion = printableASCII(kx.ServerVersion, maxServerVersion)
	return kx
}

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
	if !isBool(pq) || !ok || printableASCII(version, maxServerVersion) != version {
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

// Causes of a classical key exchange, derived from the server's
// identification line. WebSSH offers mlkem768x25519-sha256 first; it does
// not implement sntrup761x25519-sha512@openssh.com.
const (
	// CauseJumpHost: the target negotiated the hybrid, a jump host did not.
	CauseJumpHost = "jump_host"
	// CauseSntrupOnly: OpenSSH 8.5 to 9.8, whose only post-quantum
	// exchange is sntrup761x25519-sha512@openssh.com.
	CauseSntrupOnly = "sntrup_only"
	// CauseOldOpenSSH: OpenSSH before 8.5 has no post-quantum exchange.
	CauseOldOpenSSH = "openssh_old"
	// CauseServerConfig: OpenSSH 9.9 or later offers the hybrid by
	// default, so its KexAlgorithms leaves it out.
	CauseServerConfig = "server_config"
	// CauseOther: another SSH server (Dropbear, network devices) that
	// does not offer mlkem768x25519-sha256.
	CauseOther = "other"
)

var openSSHVersion = regexp.MustCompile(`^SSH-[0-9.]+-OpenSSH_(?:for_Windows_)?([0-9]+)\.([0-9]+)`)

// KeyExchangeCause explains a classical key exchange from the server's
// identification line.
func KeyExchangeCause(kx KeyExchange) string {
	if client.PostQuantum(kx.Method) {
		return CauseJumpHost
	}
	m := openSSHVersion.FindStringSubmatch(kx.ServerVersion)
	if m == nil {
		return CauseOther
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	switch {
	case err1 != nil || err2 != nil:
		return CauseOther
	case major > 9 || major == 9 && minor >= 9:
		return CauseServerConfig
	case major > 8 || major == 8 && minor >= 5:
		return CauseSntrupOnly
	}
	return CauseOldOpenSSH
}

// KeyExchangeGroup counts the saved hosts whose last connection used the
// same classical key exchange with the same server version, and so the same
// cause. It names no user, host or address: the report is for
// administrators, who do not see other users' saved hosts otherwise.
type KeyExchangeGroup struct {
	Method        string
	ServerVersion string
	Cause         string
	Hosts         int
	// LastCheckedAt is the latest connection among the hosts.
	LastCheckedAt time.Time
}

// KeyExchangeReport groups the saved hosts whose last connection did not
// use a post-quantum key exchange on every hop.
type KeyExchangeReport struct {
	Classical []KeyExchangeGroup
	// ClassicalHosts and PostQuantum count the saved hosts of each kind.
	ClassicalHosts int
	PostQuantum    int
	// Truncated is set when more than MaxKeyExchangeReport groups exist;
	// the hosts of the groups left out still count in ClassicalHosts.
	Truncated bool
}

// MaxKeyExchangeReport bounds the groups of one report.
const MaxKeyExchangeReport = 1000

type keyExchangeGroupKey struct{ method, version, cause string }

// KeyExchangeReport reads the recorded key exchanges of every user's
// saved hosts. Hosts never connected since the recording began are not
// in it. Groups are ordered by host count, largest first.
func (s *Service) KeyExchangeReport(ctx context.Context) (KeyExchangeReport, error) {
	var out KeyExchangeReport
	groups := map[keyExchangeGroupKey]*KeyExchangeGroup{}
	err := s.DB.Read(ctx, func(tx *store.Tx) error {
		// legacy_extra is canonical JSON, so the member name appears
		// quoted exactly like this when the host has the member.
		rows, err := tx.QueryContext(ctx, `SELECT field_order, legacy_extra, `+columns(profileTable)+
			` FROM `+profileTable.name+` WHERE instr(legacy_extra, ?) > 0`,
			`"`+keyExchangeField+`":`)
		if err != nil {
			return fmt.Errorf("hosts: read %s: %w", profileTable.name, err)
		}
		defer rows.Close()
		for rows.Next() {
			var order, extra string
			values := make([]sql.NullString, len(profileTable.fields))
			dest := []any{&order, &extra}
			for i := range values {
				dest = append(dest, &values[i])
			}
			if err := rows.Scan(dest...); err != nil {
				return fmt.Errorf("hosts: read %s: %w", profileTable.name, err)
			}
			r, err := assemble(profileTable, order, extra, values)
			if err != nil {
				return fmt.Errorf("hosts: read %s: %w", profileTable.name, err)
			}
			v, _ := r.get(keyExchangeField)
			kx, ok := parseKeyExchange(v)
			if !ok {
				continue
			}
			if kx.PostQuantum {
				out.PostQuantum++
				continue
			}
			out.ClassicalHosts++
			key := keyExchangeGroupKey{kx.Method, kx.ServerVersion, KeyExchangeCause(kx)}
			g := groups[key]
			if g == nil {
				if len(groups) >= MaxKeyExchangeReport {
					out.Truncated = true
					continue
				}
				g = &KeyExchangeGroup{Method: key.method, ServerVersion: key.version, Cause: key.cause}
				groups[key] = g
			}
			g.Hosts++
			if kx.CheckedAt.After(g.LastCheckedAt) {
				g.LastCheckedAt = kx.CheckedAt
			}
		}
		return rows.Err()
	})
	if err != nil {
		return KeyExchangeReport{}, err
	}
	for _, g := range groups {
		out.Classical = append(out.Classical, *g)
	}
	slices.SortFunc(out.Classical, func(a, b KeyExchangeGroup) int {
		if c := cmp.Compare(b.Hosts, a.Hosts); c != 0 {
			return c
		}
		return cmp.Or(cmp.Compare(a.Cause, b.Cause), cmp.Compare(a.ServerVersion, b.ServerVersion), cmp.Compare(a.Method, b.Method))
	})
	return out, nil
}
