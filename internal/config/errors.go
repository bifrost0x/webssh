package config

import "fmt"

// Error is a configuration the Python release refuses to start with, or a
// value the Go release refuses. Message is the operator-facing text; for
// values the Python release rejects it is the Python message.
type Error struct {
	// Variable names the environment variable at fault, when there is one.
	Variable string
	Message  string
}

func (e *Error) Error() string { return e.Message }

func configError(variable, message string) error {
	return &Error{Variable: variable, Message: message}
}

// WarningKind classifies a startup warning.
type WarningKind string

const (
	// WarnPython repeats a warning the Python release prints for the same
	// configuration.
	WarnPython WarningKind = "python"
	// WarnInfo repeats an informational line of the Python release.
	WarnInfo WarningKind = "info"
	// WarnSecurity repeats a compatibility warning of the Python release's
	// homelab profile (SECURITY_CONFIG_WARNINGS).
	WarnSecurity WarningKind = "security"
	// WarnQuirk marks a value that keeps its Python meaning although it is
	// written in an unusual way, for example " true", which counts as
	// false.
	WarnQuirk WarningKind = "quirk"
	// WarnObsolete marks a variable that has no meaning in the Go release,
	// for example the Gunicorn settings.
	WarnObsolete WarningKind = "obsolete"
	// WarnProxy and WarnOrigin explain the effect of the proxy and origin
	// settings in the Go release.
	WarnProxy  WarningKind = "proxy"
	WarnOrigin WarningKind = "origin"
	// WarnTimeZone reports a TZ value the Go runtime cannot load.
	WarnTimeZone WarningKind = "timezone"
	// WarnSecret reports how the application secret was found.
	WarnSecret WarningKind = "secret"
	// WarnDotenv reports what the .env file of the installation added and
	// the statements python-dotenv would skip.
	WarnDotenv WarningKind = "dotenv"
	// WarnLimit names a limit that makes a feature fail or shrink, for
	// example a folder-archive limit above the temporary storage quota.
	WarnLimit WarningKind = "limit"
	// WarnAccess names a filter left open, so that access is wider than
	// an operator may expect, for example Tailscale SSH without a list of
	// remote users.
	WarnAccess WarningKind = "access"
)

// Routine marks a startup message that describes an expected state
// rather than a fault, so the start log does not report it as a warning.
type Routine uint8

const (
	// NotRoutine is a warning the operator should act on.
	NotRoutine Routine = iota
	// RoutineInfo is an expected state, for example a persisted secret
	// that was loaded.
	RoutineInfo
	// RoutineHomelab is a value the homelab profile sets on purpose
	// (wildcard origins, cookies over HTTP, internal SSH targets). The
	// start log folds these into one line.
	RoutineHomelab
	// RoutineHomelabUnset is a protection the homelab profile leaves off
	// only because its variable is not set (ALLOWED_HOSTS). It shares the
	// homelab line but is named there separately, since nobody chose it.
	RoutineHomelabUnset
)

// Warning is one startup message for the log. It never contains secret
// values.
type Warning struct {
	Kind     WarningKind
	Variable string
	Message  string
	Routine  Routine
}

func (w Warning) String() string {
	if w.Variable == "" {
		return fmt.Sprintf("%s: %s", w.Kind, w.Message)
	}
	return fmt.Sprintf("%s: %s: %s", w.Kind, w.Variable, w.Message)
}
