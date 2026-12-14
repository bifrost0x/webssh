package transfer

import (
	"context"
	"net/netip"
	"strings"

	"github.com/bifrost0x/webssh/internal/files"
)

// runCopy is the background job of one host-to-host copy. It owns r until
// the final state.
func (m *Manager) runCopy(ctx context.Context, c files.Caller, r *record, src, dst files.Backend) {
	defer m.work.Done()
	defer r.cancel(nil)
	progress := m.progress(r, 0)
	cp := &copier{
		src: src, dst: dst, sameSource: r.sourceID == r.destID, fold: dst.Capabilities().CaseInsensitive,
		sameServer: m.sameServer(r.owner, r.sourceID, r.destID),
		replace:    r.policy == ConflictReplace, chunk: m.o.ChunkSize,
		bud: &budget{maxBytes: m.o.Limits.MaxArchive, maxMembers: m.o.Limits.MaxMembers, maxDepth: m.o.Limits.MaxDepth},
		progress: func(path string, total, size int64) {
			// Python reported the bytes of the whole copy against the size
			// of the current file.
			progress.update(total, max(total, size), baseName(path))
		},
	}
	if nc, ok := dst.(files.NameChecker); ok {
		cp.validName = nc.ValidName
	}
	err := cp.run(ctx, r.path, r.destPath)
	progress.done()
	dest := r.targetFields(m, true)
	extra := []any{"destination_target_host", dest[3], "destination_share", dest[5], "destination_filename", baseName(r.destPath)}
	if err == nil {
		if m.finish(r, Completed, nil, true) {
			m.auditOp(r, c.P, "server_to_server_copy", "COMPLETED", cp.bud.used, extra...)
		}
		return
	}
	f := budgetLimit(endedBy(ctx, err, opCopy), err, LimitRemoteTransfer, m.o.Limits.MaxArchive)
	state := Failed
	if f.Code == errCancelled.Code {
		state = Cancelled
	}
	if m.finish(r, state, &f, true) {
		m.o.Logger.Info("host-to-host copy ended", "user_id", c.P.UserID, "transfer_id", r.id, "code", string(f.Code))
		m.auditOp(r, c.P, "server_to_server_copy", string(f.Code), cp.bud.used, extra...)
	}
}

// sameServer reports whether two sources of one owner reach the same
// server with the same account: the same kind and server key (a local
// source: the same id).
func (m *Manager) sameServer(o principalKey, a, b string) bool {
	if m.o.Describe == nil {
		return false
	}
	da, okA := m.o.Describe(o.userID, o.session, a)
	db, okB := m.o.Describe(o.userID, o.session, b)
	ka := serverKey(da)
	return okA && okB && da.Kind == db.Kind && ka != "" && ka == serverKey(db)
}

// serverKey names the account and server of a source as the copy compares
// them: the account with an SFTP endpoint (host:port) or an SMB one
// (host/share), with the host name in lower case and without a trailing
// dot, and an IP address in its canonical form (IPv4-mapped IPv6 as IPv4);
// SMB account and share names do not depend on case. Two accounts of one
// server can see different trees (a chroot, an SMB [homes] share), so
// they count as two servers. Two names of one server, or a name and its
// address, are not recognised: nothing here resolves names.
func serverKey(d files.Descriptor) string {
	if d.Endpoint == "" {
		return d.Target
	}
	account, ok := strings.CutSuffix(d.Target, "@"+d.Endpoint)
	if !ok {
		return ""
	}
	switch d.Kind {
	case files.KindSFTP:
		if i := strings.LastIndexByte(d.Endpoint, ':'); i > 0 {
			return account + "@" + hostKey(d.Endpoint[:i]) + d.Endpoint[i:]
		}
	case files.KindSMB:
		if i := strings.LastIndexByte(d.Endpoint, '/'); i > 0 {
			return strings.ToLower(account) + "@" + hostKey(d.Endpoint[:i]) + "/" + strings.ToLower(d.Endpoint[i+1:])
		}
	}
	return d.Target
}

func hostKey(host string) string {
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return a.Unmap().String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}
