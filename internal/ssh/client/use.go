package client

import (
	"context"

	"github.com/bifrost0x/webssh/internal/netpolicy"
)

// ForAutomation marks the connections dialed with ctx as unattended
// automation runs. The mark only names the role in the record of an
// address admitted by SSH_ALLOWED_INTERNAL_NETWORKS.
func ForAutomation(ctx context.Context) context.Context {
	return netpolicy.WithUse(ctx, netpolicy.UseAutomation)
}

// ForFileTransfer marks the connections dialed with ctx as file
// connections (Quick SFTP), like ForAutomation.
func ForFileTransfer(ctx context.Context) context.Context {
	return netpolicy.WithUse(ctx, netpolicy.UseFileTransfer)
}
