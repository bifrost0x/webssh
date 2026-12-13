package main

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files/smb"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/store"
	"github.com/bifrost0x/webssh/internal/vault"
)

func enableCredentials(t *testing.T, sys *system) {
	t.Helper()
	err := sys.db.Write(t.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(t.Context(), `INSERT INTO settings_app (key, value, source, updated_us) VALUES
			('credentials_enabled', 'true', 'admin', 0), ('credentials_enabled_revision', '"r1"', 'admin', 0)`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The wired vault reaches the saved hosts and jump hosts of internal/hosts
// and gives the terminal adapter the assigned password only for the
// unchanged target.
func TestCredentialsWiring(t *testing.T) {
	sys, ts := openTestSystem(t, nil)
	c := signUp(t, ts.URL, "admin1", "first-password-1")
	enableCredentials(t, sys)
	ctx := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1"})
	j := func(s string) jsontext.Value { return jsontext.Value(s) }
	profile, err := sys.hosts.SaveProfile(ctx, 1, protocol.HostsProfileSave{Name: j(`"Box"`), Host: j(`"box.example"`),
		Port: j(`22`), Username: j(`"root"`), AuthType: j(`"password"`)})
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(profile, &rec)
	apply := func(method string, payload map[string]any) error {
		mutation := map[string]any{"method": method}
		maps.Copy(mutation, payload)
		body, _ := json.Marshal(map[string]any{"operation": "native", "mutation": mutation})
		out, err := sys.vault.Prepare(ctx, body)
		if err != nil {
			return err
		}
		var in struct {
			Intent string `json:"intent"`
		}
		_ = json.Unmarshal(out, &in)
		payload["intent"] = in.Intent
		body, _ = json.Marshal(payload)
		_, err = sys.vault.Apply(ctx, method, "", body, "")
		return err
	}
	if err := apply(vault.MethodCreate, map[string]any{"resource_id": rec.ID, "name": "Box", "password": "box-secret", "confirm_target": true}); err != nil {
		t.Fatal(err)
	}
	saved := savedPasswords{sys.vault}
	// A connection gets a saved password only for its own principal and
	// only over HTTPS (connection_password).
	conn := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1", Secure: true})
	plain := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1"})
	other := principal.With(t.Context(), principal.Principal{UserID: 2, SessionID: "s2", Secure: true})
	if _, err := saved.Password(plain, 1, rec.ID); fault.CodeOf(err) != fault.HTTPSRequired {
		t.Errorf("without HTTPS: %v", err)
	}
	if _, err := saved.Password(other, 1, rec.ID); fault.CodeOf(err) != fault.AuthenticationNeeded {
		t.Errorf("another user: %v", err)
	}
	if _, err := saved.Password(t.Context(), 1, rec.ID); fault.CodeOf(err) != fault.AuthenticationNeeded {
		t.Errorf("without a principal: %v", err)
	}
	if _, err := saved.TargetPassword(plain, principal.Principal{UserID: 1, SessionID: "s1"}, "c", "t", "h", 22, "u", "", ""); fault.CodeOf(err) != fault.HTTPSRequired {
		t.Errorf("target password without HTTPS: %v", err)
	}
	if pw, err := saved.Password(conn, 1, rec.ID); err != nil || pw != "box-secret" {
		t.Fatalf("saved password: %q %v", pw, err)
	}
	if _, err := saved.Password(conn, 1, "jump:none"); fault.CodeOf(err) != fault.CredentialMissing {
		t.Errorf("unknown resource: %v", err)
	}
	if _, err := sys.hosts.SaveProfile(ctx, 1, protocol.HostsProfileSave{ID: j(`"` + rec.ID + `"`), Name: j(`"Box"`),
		Host: j(`"elsewhere.example"`), Port: j(`22`), Username: j(`"root"`), AuthType: j(`"password"`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := saved.Password(conn, 1, rec.ID); fault.CodeOf(err) != fault.CredentialTargetChanged {
		t.Errorf("moved host: %v", err)
	}
	// create_for_resource through the hosts adapter.
	if err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": "jump", "confirm_target": true, "name": "J", "password": "jump-secret",
		"resource": map[string]any{"name": "Jump", "host": "jump.example", "port": 22, "username": "u", "auth_type": "password"}}); err != nil {
		t.Fatal(err)
	}
	jumps, err := sys.hosts.JumpHosts(t.Context(), 1)
	if err != nil || len(jumps) != 1 {
		t.Fatalf("jump hosts %v %v", jumps, err)
	}
	var jr struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(jumps[0], &jr)
	if pw, err := saved.Password(conn, 1, "jump:"+jr.ID); err != nil || pw != "jump-secret" {
		t.Fatalf("jump password: %q %v", pw, err)
	}
	// An SMB share created with its password (create_for_resource), and
	// the password of the saved share for exactly its fields.
	if err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": "smb", "confirm_target": true, "name": "S", "password": "smb-secret",
		"resource": map[string]any{"name": "Files", "host": "nas.example", "share": "Data", "domain": "", "username": "u"}}); err != nil {
		t.Fatal(err)
	}
	shares, err := (&smb.Shares{DB: sys.db}).List(t.Context(), 1)
	if err != nil || len(shares) != 1 {
		t.Fatalf("shares %v %v", shares, err)
	}
	var sr struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(shares[0], &sr)
	share := smb.ShareFields{Host: "nas.example", Share: "Data", Username: "u"}
	p1 := principal.Principal{UserID: 1, SessionID: "s1", Secure: true}
	if pw, err := saved.ConnectionPassword(conn, p1, smb.CredentialRequest{CredentialID: "smb:" + sr.ID, Target: share}); err != nil || string(pw) != "smb-secret" {
		t.Fatalf("smb password: %q %v", pw, err)
	}
	// The SMB service takes the saved password from the vault and goes on
	// to the network; the share is not an allowed target here, so the
	// attempt ends there instead of being refused as invalid input.
	svc := &smb.Service{Config: smb.Config{Network: smbNetwork(sys.policy), ConnectTimeout: time.Second, IOIdleTimeout: time.Second},
		Sources: sys.fileSources, Passwords: saved}
	_, _, err = svc.Connect(conn, p1, 1, smb.ConnectRequest{RequestID: "r1", CredentialID: "smb:" + sr.ID,
		Target: smb.Target{Host: share.Host, Share: share.Share, Username: share.Username}}, func() bool { return true })
	if fault.CodeOf(err) != fault.SMBTargetNotAllowed {
		t.Errorf("smb connect with the saved password: %v", err)
	}
	moved := share
	moved.Share = "Other"
	if _, err := saved.ConnectionPassword(conn, p1, smb.CredentialRequest{CredentialID: "smb:" + sr.ID, Target: moved}); fault.CodeOf(err) != fault.CredentialTargetChanged {
		t.Errorf("other share: %v", err)
	}
	if _, err := saved.ConnectionPassword(plain, principal.Principal{UserID: 1, SessionID: "s1"}, smb.CredentialRequest{CredentialID: "smb:" + sr.ID, Target: share}); fault.CodeOf(err) != fault.HTTPSRequired {
		t.Errorf("smb without HTTPS: %v", err)
	}
	// A saved host named without a token: the connection must be the host.
	if _, err := saved.TargetPassword(conn, p1, "jump:"+jr.ID, "", "jump.example", 22, "u", "", ""); fault.CodeOf(err) != fault.CredentialTargetChanged {
		t.Errorf("jump host as a typed target: %v", err)
	}
	if err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": "ssh", "confirm_target": true, "name": "H", "password": "host-secret",
		"resource": map[string]any{"name": "Host", "host": "host.example", "port": 22, "username": "u", "auth_type": "password"}}); err != nil {
		t.Fatal(err)
	}
	profiles, err := sys.hosts.Profiles(t.Context(), 1)
	if err != nil || len(profiles) != 2 {
		t.Fatalf("hosts %v %v", profiles, err)
	}
	var hr struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(profiles[1], &hr)
	if pw, err := saved.TargetPassword(conn, p1, hr.ID, "", "host.example", 22, "u", "", ""); err != nil || pw != "host-secret" {
		t.Errorf("assigned password of the host: %q %v", pw, err)
	}
	if _, err := saved.TargetPassword(conn, p1, hr.ID, "", "other.example", 22, "u", "", ""); fault.CodeOf(err) != fault.CredentialTargetChanged {
		t.Errorf("assigned password for another address: %v", err)
	}
	if err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": "smb", "confirm_target": true, "name": "S2", "password": "x",
		"resource": map[string]any{"name": "Leak", "host": "nas.example", "share": "Data", "username": "u", "password": "no"}}); err == nil {
		t.Error("a share with a password member was saved")
	}
	// HTTP needs HTTPS: the browser's Origin states it behind a proxy.
	u, _ := url.Parse(ts.URL)
	for origin, want := range map[string]int{"": http.StatusForbidden, "https://" + u.Host: http.StatusOK} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/api/credentials/state", nil)
		req.Header.Set("Accept", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want || (want == http.StatusOK && !strings.Contains(string(raw), `"credential_status":"changed"`)) {
			t.Errorf("origin %q: %d %s", origin, resp.StatusCode, raw)
		}
	}
}

// A resource created with its password through the real stores: the
// assignment runs in the transaction of the record, so a failure stores
// neither, and a saved password needs the step-up before anything exists.
func TestCreateForResourceIsAtomic(t *testing.T) {
	sys, ts := openTestSystem(t, nil)
	signUp(t, ts.URL, "admin1", "first-password-1")
	enableCredentials(t, sys)
	ctx := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1"})
	apply := func(method string, payload map[string]any) (jsontext.Value, error) {
		mutation := map[string]any{"method": method}
		maps.Copy(mutation, payload)
		body, _ := json.Marshal(map[string]any{"operation": "native", "mutation": mutation})
		out, err := sys.vault.Prepare(ctx, body)
		if err != nil {
			return nil, err
		}
		var in struct {
			Intent string `json:"intent"`
		}
		_ = json.Unmarshal(out, &in)
		payload["intent"] = in.Intent
		body, _ = json.Marshal(payload)
		return sys.vault.Apply(ctx, method, "", body, "")
	}
	stored := func() int {
		l, err := sys.hosts.Profiles(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		j, err := sys.hosts.JumpHosts(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return len(l) + len(j)
	}
	host := map[string]any{"name": "Box", "host": "box.example", "port": 22, "username": "root", "auth_type": "password"}
	// The password name is invalid: the host is rolled back with it.
	if _, err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": "ssh", "confirm_target": true,
		"name": " ", "password": "x", "resource": host}); fault.CodeOf(err) != fault.InvalidRequest {
		t.Fatalf("invalid password name: %v", err)
	}
	if n := stored(); n != 0 {
		t.Fatalf("%d records stored without their password", n)
	}
	if _, err := apply(vault.MethodCreate, map[string]any{"name": "Shared", "password": "shared-secret"}); err != nil {
		t.Fatal(err)
	}
	state, err := sys.vault.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var view struct {
		Credentials []struct {
			ID string `json:"id"`
		} `json:"credentials"`
		Profiles []jsontext.Value `json:"profiles"`
	}
	if err := json.Unmarshal(state, &view); err != nil || len(view.Credentials) != 1 {
		t.Fatalf("state %s %v", state, err)
	}
	for _, kind := range []string{"ssh", "jump"} {
		_, err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": kind, "confirm_target": true,
			"credential_id": view.Credentials[0].ID, "resource": host})
		if fault.CodeOf(err) != fault.StepUpRequired {
			t.Fatalf("%s with a saved password and no step-up: %v", kind, err)
		}
		if n := stored(); n != 0 {
			t.Fatalf("%s: %d records stored before the step-up", kind, n)
		}
	}
	if state, err = sys.vault.State(ctx); err != nil || strings.Contains(string(state), `"credential_id":"`) {
		t.Fatalf("assignments after refused creates: %s %v", state, err)
	}
	// A taken name is reported as such.
	if _, err := sys.hosts.SaveProfile(ctx, 1, protocol.HostsProfileSave{Name: jsontext.Value(`"Box"`), Host: jsontext.Value(`"a.example"`),
		Username: jsontext.Value(`"u"`), AuthType: jsontext.Value(`"password"`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(vault.MethodCreateForResource, map[string]any{"resource_kind": "ssh", "confirm_target": true,
		"name": "N", "password": "x", "resource": host}); fault.CodeOf(err) != fault.DuplicateName {
		t.Fatalf("taken name: %v", err)
	}
}

// An edited host and its password assignment are stored together through
// the real stores, or not at all.
func TestEditWithPasswordIsAtomic(t *testing.T) {
	sys, ts := openTestSystem(t, nil)
	signUp(t, ts.URL, "admin1", "first-password-1")
	enableCredentials(t, sys)
	ctx := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1"})
	apply := func(method string, payload map[string]any) error {
		mutation := map[string]any{"method": method}
		maps.Copy(mutation, payload)
		body, _ := json.Marshal(map[string]any{"operation": "native", "mutation": mutation})
		out, err := sys.vault.Prepare(ctx, body)
		if err != nil {
			return err
		}
		var in struct {
			Intent string `json:"intent"`
		}
		_ = json.Unmarshal(out, &in)
		payload["intent"] = in.Intent
		body, _ = json.Marshal(payload)
		_, err = sys.vault.Apply(ctx, method, "", body, "")
		return err
	}
	saved, err := sys.hosts.SaveProfile(ctx, 1, protocol.HostsProfileSave{Name: jsontext.Value(`"Box"`), Host: jsontext.Value(`"box.example"`),
		Username: jsontext.Value(`"root"`), AuthType: jsontext.Value(`"password"`)})
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(saved, &rec)
	host := func() string {
		profiles, err := sys.hosts.Profiles(t.Context(), 1)
		if err != nil || len(profiles) != 2 {
			t.Fatalf("profiles %v %v", profiles, err)
		}
		var p struct {
			Host string `json:"host"`
		}
		_ = json.Unmarshal(profiles[0], &p)
		return p.Host
	}
	if err := apply(vault.MethodCreate, map[string]any{"name": "Shared", "password": "shared-secret"}); err != nil {
		t.Fatal(err)
	}
	state, _ := sys.vault.State(ctx)
	var view struct {
		Credentials []struct {
			ID string `json:"id"`
		} `json:"credentials"`
	}
	_ = json.Unmarshal(state, &view)
	edit := map[string]any{"id": rec.ID, "name": "Box", "host": "moved.example", "port": 22, "username": "root", "auth_type": "password"}
	if err := apply(vault.MethodAssign, map[string]any{"resource_id": rec.ID, "credential_id": view.Credentials[0].ID,
		"confirm_target": true, "resource": edit}); fault.CodeOf(err) != fault.StepUpRequired {
		t.Fatalf("edit binding a saved password without step-up: %v", err)
	}
	if h := host(); h != "box.example" {
		t.Fatalf("host %q changed before the step-up", h)
	}
	if err := apply(vault.MethodCreate, map[string]any{"resource_id": rec.ID, "name": "shared", "password": "x",
		"confirm_target": true, "resource": edit}); fault.CodeOf(err) != fault.DuplicateName {
		t.Fatalf("edit with a taken password name: %v", err)
	}
	if h := host(); h != "box.example" {
		t.Fatalf("host %q changed although the password was refused", h)
	}
	if err := apply(vault.MethodCreate, map[string]any{"resource_id": rec.ID, "name": "Fresh", "password": "fresh-secret",
		"confirm_target": true, "resource": edit}); err != nil {
		t.Fatal(err)
	}
	if h := host(); h != "moved.example" {
		t.Fatalf("host %q after the edit", h)
	}
	secure := principal.With(t.Context(), principal.Principal{UserID: 1, SessionID: "s1", Secure: true})
	if pw, err := (savedPasswords{sys.vault}).Password(secure, 1, rec.ID); err != nil || pw != "fresh-secret" {
		t.Fatalf("password of the edited host: %q %v", pw, err)
	}
}
