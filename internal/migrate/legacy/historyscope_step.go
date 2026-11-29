package legacy

import (
	"context"
	"errors"
	"fmt"

	"github.com/bifrost0x/webssh/internal/accounts"
	"github.com/bifrost0x/webssh/internal/store"
)

// historyScopeStep verifies entity A04: the browser-storage namespace Go
// derives for each migrated account equals the one the Python release
// derives (app/browser_identity.py), bit for bit, so the browser keeps
// the recent connections, favourites and topology layout (D-10). The
// input, accounts_users.history_generation, is written by E01.
//
// A restore resealed under the installation's SECRET_KEY
// (UnderInstallationKey) cannot keep the archive's namespace, which is
// keyed with the archive's SECRET_KEY: there the namespace is verified
// from its inputs (id, username, generation) under the active key.
type historyScopeStep struct {
	scopes  map[int64]string
	inputs  map[int64]historyInputs
	order   []int64
	rekeyed bool
}

type historyInputs struct{ username, generation string }

// browserScoper derives the namespace; *keyring.Ring provides it.
type browserScoper interface {
	BrowserScope(userID int64, username, generation string) string
}

func (*historyScopeStep) Entity() string { return "A04" }

func (*historyScopeStep) Version() int { return 1 }

func (s *historyScopeStep) Read(ctx context.Context, src *Source) error {
	users, err := src.Users(ctx)
	if err != nil {
		return err
	}
	s.scopes, s.inputs, s.rekeyed = map[int64]string{}, map[int64]historyInputs{}, src.Rekeyed()
	for _, u := range users {
		scope, err := src.ConnectionHistoryScope(u)
		if err != nil {
			return &StepError{UserID: u.ID, Err: err}
		}
		generation, err := u.HistoryGeneration()
		if err != nil {
			return &StepError{UserID: u.ID, Err: err}
		}
		s.scopes[u.ID] = scope
		s.inputs[u.ID] = historyInputs{username: u.Username, generation: generation}
		s.order = append(s.order, u.ID)
	}
	return nil
}

func (*historyScopeStep) Write(context.Context, *store.Tx, Sealer) error { return nil }

func (s *historyScopeStep) Verify(ctx context.Context, tx *store.Tx, open Opener) error {
	scoper, ok := open.(browserScoper)
	if !ok {
		return fmt.Errorf("legacy: %T cannot derive the browser namespace", open)
	}
	for _, id := range s.order {
		a, err := accounts.GetTx(ctx, tx, id)
		if err != nil {
			return &StepError{UserID: id, Err: err}
		}
		want := s.scopes[id]
		if s.rekeyed {
			in := s.inputs[id]
			want = scoper.BrowserScope(id, in.username, in.generation)
		}
		if scoper.BrowserScope(a.ID, a.Username, a.HistoryGeneration) != want {
			return &StepError{UserID: id, Err: errors.New("legacy: the browser history namespace differs from the Python release's")}
		}
	}
	return nil
}

func (s *historyScopeStep) Report() StepReport {
	note := "browser history namespaces verified equal for every account"
	if s.rekeyed {
		note = "restored under the installation's SECRET_KEY: browser history namespaces follow that key " +
			"(their inputs verified equal for every account); browser-local data stored under the archive's key is not shown"
	}
	return StepReport{Entity: "A04", Version: 1, Read: len(s.order), Written: len(s.order), Notes: []string{note}}
}
