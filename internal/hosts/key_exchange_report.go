package hosts

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
)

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
	// Cut after sorting, so many small groups cannot push a large one out.
	if len(out.Classical) > MaxKeyExchangeReport {
		out.Classical, out.Truncated = out.Classical[:MaxKeyExchangeReport], true
	}
	return out, nil
}
