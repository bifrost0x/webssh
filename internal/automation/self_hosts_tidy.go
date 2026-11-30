package automation

import (
	"context"
	"errors"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// tidySelfHosts removes the findings of hosts that run WebSSH that no
// longer count: of removed accounts or an earlier incarnation, older than
// selfHostFresh, and of saved hosts that were deleted.
func (s *Service) tidySelfHosts(ctx context.Context) error {
	type row struct {
		user        int64
		resource    string
		detected    int64
		incarnation string
	}
	var rows []row
	err := s.jobsRead(ctx, func(tx *store.Tx) error {
		r, err := tx.QueryContext(ctx, `SELECT user_id, resource_id, detected_at, incarnation FROM automation_self_hosts ORDER BY user_id`)
		if err != nil {
			return err
		}
		for r.Next() {
			var x row
			if err := r.Scan(&x.user, &x.resource, &x.detected, &x.incarnation); err != nil {
				_ = r.Close()
				return err
			}
			rows = append(rows, x)
		}
		return errors.Join(r.Err(), r.Close())
	})
	if err != nil || len(rows) == 0 {
		return err
	}
	since := s.o.Now().Add(-selfHostFresh).Unix()
	type account struct {
		gone        bool
		incarnation string
		hosts       map[string]bool
	}
	accounts := map[int64]*account{}
	var drop []row
	for _, x := range rows {
		a := accounts[x.user]
		if a == nil {
			a = &account{}
			inc, err := s.incarnation(ctx, x.user)
			switch {
			case fault.CodeOf(err) == fault.NotFound:
				a.gone = true
			case err != nil:
				return err
			default:
				a.incarnation = inc
				inv, err := s.inventory(ctx, x.user)
				if err != nil {
					return err
				}
				a.hosts = map[string]bool{}
				for _, h := range inv.profiles {
					a.hosts[h.ResourceID] = true
				}
			}
			accounts[x.user] = a
		}
		if a.gone || x.incarnation != a.incarnation || x.detected < since || !a.hosts[x.resource] {
			drop = append(drop, x)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	return s.jobsWrite(ctx, func(tx *store.Tx) error {
		for _, x := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM automation_self_hosts WHERE user_id = ? AND resource_id = ? AND detected_at = ?`,
				x.user, x.resource, x.detected); err != nil {
				return err
			}
		}
		return nil
	})
}
