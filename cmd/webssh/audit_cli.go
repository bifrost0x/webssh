package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/bifrost0x/webssh/internal/audit"
	"github.com/bifrost0x/webssh/internal/config"
	"github.com/bifrost0x/webssh/internal/keyring"
)

// auditSeal is the seal of the audit log under the installation's keyring.
func auditSeal(ring *keyring.Ring) *audit.Seal {
	return audit.NewSeal(func(msg []byte) []byte { return ring.MAC(keyring.AuditSeal, msg) })
}

// commandSeal is the seal for a command that has not opened the data. An
// installation that never started has no keyring yet and gets none.
func commandSeal(cfg config.Config) (*audit.Seal, error) {
	_, material, err := keyring.MaterialLocation(cfg.DataDir, false)
	if err != nil || material == nil {
		return nil, err
	}
	ring, err := keyring.Open(cfg.SecretKey.Bytes(), material)
	if err != nil {
		return nil, err
	}
	return auditSeal(ring), nil
}

// runAudit is `webssh audit verify`: it compares the audit log with its
// seal and changes nothing, so it can run beside the server. Exit status 1
// means that sealed lines were changed, removed or joined by others, or that
// the log has lines and none of them is sealed.
func runAudit(_ context.Context, args []string, s streams) int {
	if len(args) != 1 || args[0] != "verify" {
		return usageError(s.stderr, "usage: webssh audit verify")
	}
	cfg, err := loadConfigReadOnly()
	if err != nil {
		return fail(s, err)
	}
	seal, err := commandSeal(cfg)
	if err != nil {
		return fail(s, err)
	}
	if seal == nil {
		return fail(s, fmt.Errorf("%s has no keyring yet; start WebSSH once", cfg.DataDir))
	}
	r, err := audit.CheckSeal(filepath.Join(cfg.DataDir, keyring.LogsDirName), seal)
	if err != nil {
		return fail(s, err)
	}
	write(s.stdout, sealSummary(r))
	if !r.Intact() || r.Unchecked() {
		return 1
	}
	return 0
}

func sealSummary(r audit.SealReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Audit log: %d lines, %d sealed", r.Lines, r.Sealed)
	if r.Since != "" {
		fmt.Fprintf(&b, " since %s", r.Since)
	}
	if r.Earlier > 0 {
		fmt.Fprintf(&b, ", %d before that, which cannot be checked", r.Earlier)
	}
	b.WriteString(".\n")
	if r.OtherKey > 0 {
		fmt.Fprintf(&b, "%d seal entries were made with another secret and cannot be checked: SECRET_KEY changed or a backup was restored.\n", r.OtherKey)
	}
	if r.Older > 0 {
		fmt.Fprintf(&b, "%d seal entries are older than the oldest sealed line: their lines rotated out or were removed.\n", r.Older)
	}
	if r.Unchecked() {
		b.WriteString("No line is sealed, so nothing was checked: the seal is missing or empty, or no line was written since the upgrade or the change of SECRET_KEY.\n")
	}
	if r.Intact() {
		if r.Sealed > 0 {
			b.WriteString("The sealed lines are unchanged.\n")
		}
		return b.String()
	}
	for _, finding := range []struct {
		n    int
		text string
	}{
		{r.Unsealed, "without a seal entry: added or changed afterwards, or written by a release without the seal"},
		{r.Foreign, "between sealed ones that have entries of another secret: written before a restore brought the present one back, or rewritten afterwards"},
		{r.Changed, "that do not follow the line sealed before them: lines were removed or reordered"},
		{r.Missing, "that were sealed and are missing"},
	} {
		if finding.n > 0 {
			fmt.Fprintf(&b, "Lines %s: %d.\n", finding.text, finding.n)
		}
	}
	fmt.Fprintf(&b, "First finding: %s\n", r.First)
	return b.String()
}
