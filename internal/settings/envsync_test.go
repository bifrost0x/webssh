package settings

import (
	"slices"
	"testing"

	"github.com/bifrost0x/webssh/internal/store"
)

// start opens the service on db with the given explicit environment, as a
// restart with another Compose file does, and applies it.
func startWith(t *testing.T, s *Service, explicit map[string]bool) (App, EnvironmentSync) {
	t.Helper()
	s.env = Environment{Values: explicit, Explicit: map[string]bool{}}
	for k := range explicit {
		s.env.Explicit[k] = true
	}
	sync, err := s.SyncEnvironment(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.App(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return a, sync
}

// An installation migrated from 3.3 with AUTOMATION_ENABLED=true and
// SFTP_CHMOD_ENABLED=true in its Compose file.
const migratedFromEnvironment = `{"schema_version": 2, "automation_enabled": true, "automation_enabled_revision": "r0",
"automation_enabled_from_environment": true, "automation_effective_observed": true,
"sftp_chmod_enabled": true, "runtime_feature_migration": ["sftp_chmod_enabled"]}`

// Turning automation off through the environment and on again revokes
// every approval, and removing the Compose line keeps the value set last
// instead of reviving the older stored one.
func TestEnvironmentChangeRevokesAutomationApprovals(t *testing.T) {
	s, db := newService(t, Environment{})
	importApp(t, db, migratedFromEnvironment)

	a, sync := startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": true})
	if !a.AutomationEnabled || a.AutomationRevision != "r0" || sync.AutomationRevoked {
		t.Fatalf("unchanged environment: %+v %+v", a.AutomationRevision, sync)
	}
	a, sync = startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": false})
	off := a.AutomationRevision
	if a.AutomationEnabled || off == "r0" || len(off) != 64 || !sync.AutomationRevoked {
		t.Fatalf("disabled: %v %q %+v", a.AutomationEnabled, off, sync)
	}
	a, sync = startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": true})
	if !a.AutomationEnabled || a.AutomationRevision == off || a.AutomationRevision == "r0" || !sync.AutomationRevoked {
		t.Fatalf("enabled again: %v %q %+v", a.AutomationEnabled, a.AutomationRevision, sync)
	}
	again := a.AutomationRevision
	_, _ = startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": false})
	// The Compose line is removed: the value set last stays.
	a, sync = startWith(t, s, map[string]bool{})
	if a.AutomationEnabled || sync.AutomationRevoked || a.AutomationRevision == again {
		t.Fatalf("line removed: %v %+v", a.AutomationEnabled, sync)
	}
}

func TestRemovedEnvironmentLineDoesNotReviveRuntimeSwitch(t *testing.T) {
	s, db := newService(t, Environment{})
	importApp(t, db, migratedFromEnvironment)
	_, sync := startWith(t, s, map[string]bool{"SFTP_CHMOD_ENABLED": false})
	if !slices.Equal(sync.Followed, []string{"sftp_chmod_enabled"}) {
		t.Fatalf("followed %v", sync.Followed)
	}
	a, _ := startWith(t, s, map[string]bool{})
	if st := a.RuntimeFeature("sftp_chmod_enabled"); st.Enabled || st.Locked || !st.Migrated {
		t.Fatalf("after the line was removed: %+v", st)
	}
	// A new explicit value is stored as well.
	a, _ = startWith(t, s, map[string]bool{"SERVER_OPERATIONS_ENABLED": true})
	if st := a.RuntimeFeature("server_operations_enabled"); !st.Enabled || !st.Migrated {
		t.Fatalf("server operations: %+v", st)
	}
	a, _ = startWith(t, s, map[string]bool{})
	if st := a.RuntimeFeature("server_operations_enabled"); !st.Enabled || st.Source != "admin" {
		t.Fatalf("server operations after removal: %+v", st)
	}
}

// An administrator's choice is never replaced by the environment.
func TestAdministratorChoiceWinsOverTheEnvironment(t *testing.T) {
	s, db := newService(t, Environment{})
	importApp(t, db, migratedFromEnvironment)
	startWith(t, s, map[string]bool{})
	if _, err := s.UpdateAdmin(t.Context(), map[string]any{"sftp_chmod_enabled": false, "automation_enabled": false}); err != nil {
		t.Fatal(err)
	}
	startWith(t, s, map[string]bool{"SFTP_CHMOD_ENABLED": true, "AUTOMATION_ENABLED": true})
	a, _ := startWith(t, s, map[string]bool{})
	if a.RuntimeFeature("sftp_chmod_enabled").Enabled || a.AutomationEnabled {
		t.Fatalf("environment replaced the administrator's choice: %+v %v", a.RuntimeFeature("sftp_chmod_enabled"), a.AutomationEnabled)
	}
}

// A new installation records the effective value on its first start, so
// that a later change is seen.
func TestFirstStartRecordsTheEffectiveAutomation(t *testing.T) {
	s, _ := newService(t, Environment{})
	a, sync := startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": true})
	if !a.AutomationEnabled || sync.AutomationRevoked || len(a.AutomationRevision) != 64 {
		t.Fatalf("first start: %+v %+v", a, sync)
	}
	first := a.AutomationRevision
	if a, sync = startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": true}); a.AutomationRevision != first || sync.AutomationRevoked {
		t.Fatal("an unchanged environment rotated the revision")
	}
	if a, _ = startWith(t, s, map[string]bool{"AUTOMATION_ENABLED": false}); a.AutomationRevision == first {
		t.Fatal("disabling through the environment kept the revision")
	}
}

// For registration the later change wins, in both directions.
func TestRegistrationFollowsTheLaterChange(t *testing.T) {
	s, _ := newService(t, Environment{})
	start := func(step string, env map[string]bool, open, followed bool) {
		t.Helper()
		a, sync := startWith(t, s, env)
		if a.RegistrationEnabled != open || sync.RegistrationFollowed != followed {
			t.Fatalf("%s: open %v, followed %v", step, a.RegistrationEnabled, sync.RegistrationFollowed)
		}
	}
	save := func(open bool) {
		t.Helper()
		if _, err := s.UpdateAdmin(t.Context(), map[string]any{"registration_enabled": open}); err != nil {
			t.Fatal(err)
		}
	}
	unset := map[string]bool{}
	on, off := map[string]bool{"REGISTRATION_ENABLED": true}, map[string]bool{"REGISTRATION_ENABLED": false}

	start("new installation", unset, false, false)
	save(true)
	start("restart after opening it in Administration", unset, true, false)
	start("variable added as false", off, false, true)
	save(true)
	start("opened in Administration after the variable", off, true, false)
	start("variable removed", unset, true, false)
	save(false)
	start("variable added as true", on, true, true)
	start("restart with the same variable", on, true, false)
	start("variable removed, no saved choice left", unset, false, false)
	start("variable true again", on, true, false)
	save(false)
	start("closed in Administration after the variable", on, false, false)
	start("variable changed to false", off, false, true)
}

// The first start of this release does not know which change came last and
// keeps the saved choice, as the releases before it did.
func TestRegistrationChoiceSurvivesTheUpgrade(t *testing.T) {
	for _, saved := range []bool{true, false} {
		s, _ := newService(t, Environment{})
		if err := s.SetRegistrationEnabled(t.Context(), saved); err != nil {
			t.Fatal(err)
		}
		a, sync := startWith(t, s, map[string]bool{"REGISTRATION_ENABLED": !saved})
		if a.RegistrationEnabled != saved || sync.RegistrationFollowed {
			t.Fatalf("saved %v: open %v, followed %v", saved, a.RegistrationEnabled, sync.RegistrationFollowed)
		}
		if a, _ = startWith(t, s, map[string]bool{"REGISTRATION_ENABLED": saved}); a.RegistrationEnabled != saved {
			t.Fatalf("saved %v: the changed variable does not apply", saved)
		}
	}
}

// A restored database carries the variable of another time or installation.
// Without it the first start keeps the saved choice, so a restore never
// reopens registration.
func TestRestoreKeepsTheSavedRegistrationChoice(t *testing.T) {
	s, db := newService(t, Environment{})
	startWith(t, s, map[string]bool{"REGISTRATION_ENABLED": false})
	if err := s.SetRegistrationEnabled(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(t.Context(), func(tx *store.Tx) error {
		return ForgetRegistrationEnvironmentTx(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	if a, sync := startWith(t, s, map[string]bool{"REGISTRATION_ENABLED": true}); a.RegistrationEnabled || sync.RegistrationFollowed {
		t.Fatalf("open %v, followed %v", a.RegistrationEnabled, sync.RegistrationFollowed)
	}
}
