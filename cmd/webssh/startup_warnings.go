package main

import (
	"log/slog"
	"strings"

	"github.com/bifrost0x/webssh/internal/config"
)

// homelabSummary is the one start-log line for the values the homelab
// profile sets on purpose. Each of them used to be a warning of its own,
// which made a correct first start look broken.
const homelabSummary = "These values suit a trusted local network. Before WebSSH is reachable from other networks, " +
	"switch to the production profile (wiki: Production-Deployment)."

// logStartupWarnings writes the configuration warnings to the log, one
// line per variable: several warnings on the same variable (CORS_ORIGINS=*
// yields three) are joined into one line. The kind of a warning repeated
// from the Python release is logged as "config", since that is what the
// operator acts on. Expected states are logged at INFO, and the deliberate
// homelab values are folded into a single INFO line; a variable stays a
// warning as soon as one of its messages is not routine.
func logStartupWarnings(log *slog.Logger, warnings []config.Warning) {
	type line struct {
		kind     config.WarningKind
		variable string
		messages []string
		routine  config.Routine
	}
	var lines []*line
	byVariable := map[string]*line{}
	for _, w := range warnings {
		if w.Variable == bootstrapRegistrationVariable {
			continue // logged by warnAccountStart once the accounts are known
		}
		kind := w.Kind
		if kind == config.WarnPython {
			kind = "config"
		}
		if l := byVariable[w.Variable]; l != nil && w.Variable != "" {
			l.messages = append(l.messages, w.Message)
			if w.Routine != l.routine {
				l.routine = config.NotRoutine
			}
			continue
		}
		l := &line{kind: kind, variable: w.Variable, messages: []string{w.Message}, routine: w.Routine}
		lines = append(lines, l)
		if w.Variable != "" {
			byVariable[w.Variable] = l
		}
	}
	var homelab, details []string
	for _, l := range lines {
		message := strings.Join(l.messages, "; ")
		switch l.routine {
		case config.RoutineHomelab:
			homelab = append(homelab, l.variable)
			details = append(details, l.variable+": "+message)
		case config.RoutineInfo:
			log.Info("configuration", "kind", string(l.kind), "variable", l.variable, "message", message)
		default:
			log.Warn("configuration", "kind", string(l.kind), "variable", l.variable, "message", message)
		}
	}
	if len(homelab) > 0 {
		log.Info("homelab profile", "settings", strings.Join(homelab, ", "), "message", homelabSummary,
			"details", strings.Join(details, " | "))
	}
}
