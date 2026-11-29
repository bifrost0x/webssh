package main

import (
	"log/slog"
	"strings"

	"github.com/bifrost0x/webssh/internal/config"
)

// logStartupWarnings writes the configuration warnings to the log, one
// line per variable: several warnings on the same variable (CORS_ORIGINS=*
// yields three) are joined into one line. The kind of a warning repeated
// from the Python release is logged as "config", since that is what the
// operator acts on.
func logStartupWarnings(log *slog.Logger, warnings []config.Warning) {
	type line struct {
		kind     config.WarningKind
		variable string
		messages []string
	}
	var lines []*line
	byVariable := map[string]*line{}
	for _, w := range warnings {
		if w.Variable == bootstrapRegistrationVariable {
			continue // logged by warnBootstrapRegistration once the accounts are known
		}
		kind := w.Kind
		if kind == config.WarnPython {
			kind = "config"
		}
		if l := byVariable[w.Variable]; l != nil && w.Variable != "" {
			l.messages = append(l.messages, w.Message)
			continue
		}
		l := &line{kind: kind, variable: w.Variable, messages: []string{w.Message}}
		lines = append(lines, l)
		if w.Variable != "" {
			byVariable[w.Variable] = l
		}
	}
	for _, l := range lines {
		log.Warn("configuration", "kind", string(l.kind), "variable", l.variable, "message", strings.Join(l.messages, "; "))
	}
}
