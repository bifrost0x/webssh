package httpapi

import (
	"bytes"
	"strings"
	"testing"
)

// The security overview names the proof a protected change really takes:
// with MFA on, a password or directory sign-in alone is refused, so the
// page names the registered factors instead.
func TestSecurityPageNamesTheStepUpFactor(t *testing.T) {
	r := testRenderer(t)
	for _, c := range []struct {
		primary string
		mfa     bool
		want    string
	}{
		{"password", false, "security.confirmationPassword"},
		{"password", true, "security.confirmationFactor"},
		{"ldap", false, "security.confirmationLdap"},
		{"ldap", true, "security.confirmationFactor"},
		{"passkey", true, "security.confirmationPasskey"},
		{"oidc", true, "security.confirmationOidc"},
	} {
		var buf bytes.Buffer
		data := PageData{User: User{ID: 1, Username: "bob", Authenticated: true}, AuthenticationPrimaryMethod: c.primary,
			AccountMFAEnabled: c.mfa}
		if err := r.Render(&buf, PageSettings, data); err != nil {
			t.Fatal(err)
		}
		page := buf.String()
		for _, key := range []string{"security.confirmationPassword", "security.confirmationFactor", "security.confirmationLdap",
			"security.confirmationPasskey", "security.confirmationOidc"} {
			if strings.Contains(page, `data-i18n="`+key+`"`) != (key == c.want) {
				t.Errorf("%s, mfa=%v: %s shown=%v", c.primary, c.mfa, key, key != c.want)
			}
		}
	}
}
