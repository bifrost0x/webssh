package settings

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

func themeBody(t *testing.T, name, base string, edit func(colours map[string]string)) string {
	t.Helper()
	colours := map[string]string{}
	for _, c := range ThemeColours {
		colours[c] = "#102030"
	}
	if edit != nil {
		edit(colours)
	}
	b, err := json.Marshal(map[string]any{"name": name, "base": base, "colors": colours})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const themeA, themeB = "/api/account/themes/aaaaaaaa", "/api/account/themes/bbbbbbbb"

func TestCustomThemesOfAnAccount(t *testing.T) {
	h, mux := newHTTP(t)
	u, other := principaltest.User(2), principaltest.User(3)
	const js = "application/json"
	state := func() string {
		t.Helper()
		got, err := h.Settings.User(t.Context(), 2)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%s/%s/%d", got.Theme, got.CustomTheme, len(got.CustomThemes))
	}
	check := func(step, want string) {
		t.Helper()
		if got := state(); got != want {
			t.Errorf("%s: %s, want %s", step, got, want)
		}
	}
	r := call(t, mux, &u, "PUT", themeA, themeBody(t, "Meins <b>", "noir", nil), js)
	if r.status != 200 || r.body["custom_theme"] != "aaaaaaaa" || r.body["theme"] != "noir" {
		t.Fatalf("save: %d %s", r.status, r.raw)
	}
	check("save puts it to use", "noir/aaaaaaaa/1")
	call(t, mux, &u, "PUT", themeB, themeBody(t, "Second", "paper", nil), js)
	check("second", "paper/bbbbbbbb/2")
	call(t, mux, &u, "PUT", themeA, themeBody(t, "Renamed", "noir", nil), js)
	check("replace", "noir/aaaaaaaa/2")
	call(t, mux, &u, "POST", "/api/account/preferences", `{"theme":"noir"}`, js)
	check("the built-in theme ends the custom one", "noir//2")
	r = call(t, mux, &u, "POST", "/api/account/preferences", `{"custom_theme":"bbbbbbbb"}`, js)
	check("choose", "paper/bbbbbbbb/2")
	if strings.Contains(r.raw, "custom_theme") {
		t.Errorf("the preferences answer carries the themes: %s", r.raw)
	}
	for _, body := range []string{`{"custom_theme":"cccccccc"}`, `{"custom_theme":null}`, `{"custom_theme":"aaaaaaaa","theme":"glass"}`} {
		if r := call(t, mux, &u, "POST", "/api/account/preferences", body, js); r.status != 400 {
			t.Errorf("%s: %d", body, r.status)
		}
	}
	check("a refused choice changes nothing", "paper/bbbbbbbb/2")
	// Another account neither sees nor deletes them.
	if r := call(t, mux, &other, "DELETE", themeB, "", ""); r.status != 200 || r.raw != `{"custom_theme":"","custom_themes":[],"theme":"glass"}` {
		t.Errorf("other account: %d %s", r.status, r.raw)
	}
	call(t, mux, &u, "DELETE", themeA, "", "")
	check("delete one not in use", "paper/bbbbbbbb/1")
	call(t, mux, &u, "DELETE", themeB, "", "")
	check("delete the one in use", "paper//0")
}

func TestCustomThemeRefusals(t *testing.T) {
	_, mux := newHTTP(t)
	u := principaltest.User(2)
	put := func(path, body string) reply { return call(t, mux, &u, "PUT", path, body, "application/json") }
	for name, body := range map[string]string{
		"no name":        themeBody(t, "", "noir", nil),
		"blank edge":     themeBody(t, " a", "noir", nil),
		"long name":      themeBody(t, strings.Repeat("ä", customThemeNameLimit+1), "noir", nil),
		"control":        themeBody(t, "a\nb", "noir", nil),
		"direction mark": themeBody(t, "a\u202eb", "noir", nil),
		"unknown base":   themeBody(t, "a", "custom", nil),
		"missing colour": themeBody(t, "a", "noir", func(c map[string]string) { delete(c, "text") }),
		"extra colour":   themeBody(t, "a", "noir", func(c map[string]string) { c["x"] = "#000000" }),
		"CSS":            themeBody(t, "a", "noir", func(c map[string]string) { c["text"] = "url(//x)" }),
		"line end":       themeBody(t, "a", "noir", func(c map[string]string) { c["text"] = "#000000\n" }),
		"colour type":    `{"name":"a","base":"noir","colors":[]}`,
		"extra member":   `{"name":"a","base":"noir","colors":{},"id":"aaaaaaaa"}`,
	} {
		if r := put(themeA, body); r.status != 400 || r.body["error"] != msgInvalidTheme {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := put("/api/account/themes/UPPER-ID", themeBody(t, "a", "noir", nil)); r.status != 400 {
		t.Errorf("id: %d", r.status)
	}
	if r := put("/api/account/themes/theme0000", themeBody(t, "\U0001f469\u200d\U0001f4bb dev", "noir", nil)); r.status != 200 {
		t.Errorf("joined emoji: %d %s", r.status, r.raw)
	}
	for i := range CustomThemeLimit {
		if r := put(fmt.Sprintf("/api/account/themes/theme%04d", i), themeBody(t, strings.Repeat("ä", customThemeNameLimit), "noir", nil)); r.status != 200 {
			t.Fatalf("theme %d: %d %s", i, r.status, r.raw)
		}
	}
	if r := put(themeA, themeBody(t, "a", "noir", nil)); r.status != 409 || r.body["error"] != msgTooManyThemes {
		t.Errorf("over the limit: %d %s", r.status, r.raw)
	}
	if r := put("/api/account/themes/theme0000", themeBody(t, "still editable", "noir", nil)); r.status != 200 {
		t.Errorf("edit at the limit: %d", r.status)
	}
}

// A release without custom themes keeps the two values as they are and
// changes only the theme; a later one may store entries this one does not
// know. Both must load.
func TestCustomThemesAcrossReleases(t *testing.T) {
	entry := `{"id":"aaaaaaaa",` + themeBody(t, "a", "noir", nil)[1:]
	for _, c := range []struct{ theme, list, want string }{
		{"noir", `[` + entry + `]`, "aaaaaaaa/1"},
		{"solar", `[` + entry + `]`, "/1"},
		{"noir", `[{"id":"new","shape":1},7,` + entry + `,` + entry + `]`, "aaaaaaaa/1"},
		{"noir", `[]`, "/0"},
	} {
		u, ok := buildUser(map[string]jsontext.Value{
			keyTheme: marshalValue(c.theme), keyCustomTheme: marshalValue("aaaaaaaa"), keyCustomThemes: jsontext.Value(c.list)})
		if got := fmt.Sprintf("%s/%d", u.CustomTheme, len(u.CustomThemes)); !ok || got != c.want {
			t.Errorf("%s %.40s: %v %s, want %s", c.theme, c.list, ok, got, c.want)
		}
	}
}
