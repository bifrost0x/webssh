package main

import (
	"context"
	"encoding/json/jsontext"

	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/keysetup"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/terminal"
	"github.com/bifrost0x/webssh/internal/vault"
)

// keysetupArea wires the area "keysetup": moving a saved host from password to key sign-in (internal/keysetup).
func keysetupArea() extension {
	return extension{name: "keysetup", wire: func(sys *system) error {
		sys.realtime.Mount(keysetupService(sys).Routes()...)
		return nil
	}}
}

func keysetupService(sys *system) *keysetup.Service {
	return &keysetup.Service{Hosts: keysetupHosts{sys}, Keys: keysetupKeys{sys.vault},
		Connector: keysetupConnector{sys.terminal}, Dialer: sys.shells, Audit: sys.audit, Log: sys.log}
}

var _ keysetup.Auditor = (*audit.Logger)(nil)

type keysetupHosts struct{ sys *system }

func (h keysetupHosts) Host(ctx context.Context, owner int64, id string) (keysetup.Host, error) {
	in, err := h.sys.hosts.SignIn(ctx, owner, id)
	return keysetup.Host{Name: in.Name, Password: in.AuthType == "password", Endpoint: in.Endpoint}, err
}

func (h keysetupHosts) UseKey(ctx context.Context, owner int64, id string, host keysetup.Host, keyID string) (unused string, err error) {
	err = h.sys.hosts.UseKey(ctx, owner, id, host.Endpoint, keyID, func(ctx context.Context, tx *store.Tx, _ jsontext.Value) (err error) {
		unused, err = vault.ReleaseTx(ctx, tx, owner, vault.ResourceID(vault.ResourceSSH, id))
		return err
	})
	if err != nil {
		return "", err
	}
	return unused, nil
}

type keysetupKeys struct{ vault *vault.Service }

func setupKey(k vault.Summary, err error) (keysetup.Key, error) {
	return keysetup.Key{ID: k.ID, Name: k.Name, AuthorizedKey: k.AuthorizedKey}, err
}

func (k keysetupKeys) Create(ctx context.Context, name string, legacy bool, grant string) (keysetup.Key, error) {
	return setupKey(k.vault.Generate(ctx, name, legacy, grant))
}

func (k keysetupKeys) Get(ctx context.Context, id string) (keysetup.Key, error) {
	return setupKey(k.vault.Usable(ctx, id))
}

func (k keysetupKeys) Discard(ctx context.Context, id string) error { return k.vault.Discard(ctx, id) }

type keysetupConnector struct{ m *terminal.Manager }

func (c keysetupConnector) Target(ctx context.Context, owner int64, req protocol.OpenTarget) (client.Target, error) {
	return c.m.Target(ctx, owner, req)
}

func (keysetupConnector) NeedsVariant(t client.Target) bool { return terminal.NeedsVariant(t) }

func (c keysetupConnector) Interact(ctx context.Context, peer protocol.Peer, requestID string, t client.Target) (client.Interaction, context.Context, func(), error) {
	return c.m.InteractFiles(ctx, peer, requestID, t)
}
