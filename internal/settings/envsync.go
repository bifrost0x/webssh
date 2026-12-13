package settings

import (
	"context"
	"encoding/json/jsontext"
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// EnvironmentSync says what SyncEnvironment changed.
type EnvironmentSync struct {
	// Followed lists the stored switches that now follow the last
	// explicit environment value.
	Followed []string
	// AutomationRevoked is set when the effective AUTOMATION_ENABLED
	// changed since the last start and every approval was revoked.
	AutomationRevoked bool
	// RegistrationFollowed is set when a changed REGISTRATION_ENABLED
	// replaced the registration choice saved in Administration.
	RegistrationFollowed bool
}

// registrationEnvironment is the stored key of the REGISTRATION_ENABLED
// value seen at the last start; null stands for "not set".
const registrationEnvironment = "registration_environment"

// SyncEnvironment applies the explicit environment at every start, as
// the Python release did on each start (migrate_runtime_features and
// migrate_feature_policies):
//
//   - While no administrator chose a value, a runtime switch
//     (SFTP_CHMOD_ENABLED, SERVER_OPERATIONS_ENABLED, TMUX_ENABLED,
//     TMUX_DEFAULT) stores the last explicit environment value. Removing
//     the Compose line later keeps the behaviour set last; it never
//     revives an older stored value.
//   - automation_enabled follows AUTOMATION_ENABLED in the same way until
//     an administrator decides, and any change of the effective value
//     since the last start rotates automation_enabled_revision, so
//     schedules approved before an environment disable do not resume
//     after a later re-enable.
//   - For registration the later change wins: a REGISTRATION_ENABLED that
//     differs from the last start replaces the choice saved in
//     Administration, and a choice saved afterwards wins until the
//     variable changes again.
func (s *Service) SyncEnvironment(ctx context.Context) (EnvironmentSync, error) {
	// Most starts change nothing; the write transaction is only taken
	// when the stored values differ from what the environment asks for.
	var pending bool
	if err := s.db.Read(ctx, func(tx *store.Tx) error {
		rows, err := readApp(ctx, tx)
		if err != nil {
			return err
		}
		_, pending, err = s.syncRows(rows, func(string, jsontext.Value) error { return nil })
		return err
	}); err != nil || !pending {
		return EnvironmentSync{}, storageFault(err)
	}
	var out EnvironmentSync
	now := s.now().UnixMicro()
	err := s.db.Write(ctx, func(tx *store.Tx) error {
		rows, err := readApp(ctx, tx)
		if err != nil {
			return err
		}
		out, _, err = s.syncRows(rows, func(key string, v jsontext.Value) error {
			return putApp(ctx, tx, key, v, SourceAdmin, "", now)
		})
		return err
	})
	if err != nil {
		return EnvironmentSync{}, storageFault(err)
	}
	return out, nil
}

// syncRows applies the environment to rows through write and reports
// whether anything was written.
func (s *Service) syncRows(rows map[string]appRow, write func(string, jsontext.Value) error) (EnvironmentSync, bool, error) {
	var out EnvironmentSync
	changed := false
	put := func(key string, v jsontext.Value) error {
		rows[key] = appRow{value: v, source: SourceAdmin}
		changed = true
		return write(key, v)
	}
	var err error
	if out.Followed, err = s.syncRuntimeFeatures(rows, put); err != nil {
		return out, changed, err
	}
	if out.AutomationRevoked, err = s.syncAutomation(rows, put); err != nil {
		return out, changed, err
	}
	out.RegistrationFollowed, err = s.syncRegistration(rows, put)
	return out, changed, err
}

// ForgetRegistrationEnvironmentTx drops the REGISTRATION_ENABLED value seen
// at the last start. A restored database brings the one of another time or
// installation; comparing with it could reopen registration.
func ForgetRegistrationEnvironmentTx(ctx context.Context, tx *store.Tx) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM settings_app WHERE key = ?", registrationEnvironment)
	return err
}

// syncRegistration compares REGISTRATION_ENABLED with the last start. The
// first start that records it keeps a saved choice: which of the two is
// newer is unknown then, and an upgrade must not reopen registration. A
// replaced choice becomes null instead of a copy of the variable, so
// removing the variable later returns to the closed default.
func (s *Service) syncRegistration(rows map[string]appRow, put func(string, jsontext.Value) error) (bool, error) {
	current := jsontext.Value("null")
	explicit := s.env.Explicit["REGISTRATION_ENABLED"]
	if explicit {
		current = marshalValue(s.env.Values["REGISTRATION_ENABLED"])
	}
	last, seen := rows[registrationEnvironment]
	if seen && string(last.value) == string(current) {
		return false, nil
	}
	_, saved := asBool(rows["registration_enabled"].value)
	followed := seen && explicit && saved
	if followed {
		if err := put("registration_enabled", jsontext.Value("null")); err != nil {
			return false, err
		}
	}
	return followed, put(registrationEnvironment, current)
}

// syncRuntimeFeatures is migrate_runtime_features.
func (s *Service) syncRuntimeFeatures(rows map[string]appRow, put func(string, jsontext.Value) error) ([]string, error) {
	migrated := []string{}
	if r, ok := rows["runtime_feature_migration"]; ok {
		items, _ := asArray(r.value)
		for _, item := range items {
			if name, ok := asString(item); ok {
				migrated = append(migrated, name)
			}
		}
	}
	var followed []string
	for _, name := range runtimeFeatureOrder {
		key := RuntimeFeatures[name]
		if !s.env.Explicit[key] {
			continue
		}
		value := s.env.Values[key]
		r, present := rows[name]
		switch {
		case !present:
			migrated = append(migrated, name)
		case slices.Contains(migrated, name) && !isBoolValue(r.value, value):
		default:
			continue
		}
		if err := put(name, marshalValue(value)); err != nil {
			return nil, err
		}
		followed = append(followed, name)
	}
	if len(followed) == 0 {
		return nil, nil
	}
	return followed, put("runtime_feature_migration", marshalValue(migrated))
}

// syncAutomation is the automation part of migrate_feature_policies.
func (s *Service) syncAutomation(rows map[string]appRow, put func(string, jsontext.Value) error) (bool, error) {
	explicit, value := s.env.Explicit["AUTOMATION_ENABLED"], s.env.Values["AUTOMATION_ENABLED"]
	if _, ok := rows["automation_enabled"]; !ok {
		if err := put("automation_enabled", marshalValue(value)); err != nil {
			return false, err
		}
		if err := put("automation_enabled_revision", marshalValue(newRevision())); err != nil {
			return false, err
		}
		if explicit {
			if err := put("automation_enabled_from_environment", marshalValue(true)); err != nil {
				return false, err
			}
		}
	}
	if r, ok := rows["automation_enabled_from_environment"]; ok && isBoolValue(r.value, true) && explicit &&
		!isBoolValue(rows["automation_enabled"].value, value) {
		if err := put("automation_enabled", marshalValue(value)); err != nil {
			return false, err
		}
	}
	effective := value
	if !explicit {
		effective = isBoolValue(rows["automation_enabled"].value, true)
	}
	observed, seen := rows["automation_effective_observed"]
	if seen && isBoolValue(observed.value, effective) {
		return false, nil
	}
	_, wasBool := asBool(observed.value)
	revoked := seen && wasBool
	if revoked {
		if err := put("automation_enabled_revision", marshalValue(newRevision())); err != nil {
			return false, err
		}
	}
	return revoked, put("automation_effective_observed", marshalValue(effective))
}
