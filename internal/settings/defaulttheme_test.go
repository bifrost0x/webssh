package settings

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"testing"

	"github.com/bifrost0x/webssh/internal/store"
)

// The switch to the new default theme reaches the accounts that show the
// previous one, leaves every other choice alone and happens once.
func TestAdoptDefaultTheme(t *testing.T) {
	s, db := newService(t, Environment{})
	var custom CustomTheme
	if err := json.Unmarshal([]byte(themeBody(t, "Own", "glass", nil)), &custom); err != nil {
		t.Fatal(err)
	}
	custom.ID = "aaaaaaaa"
	put := func(id int64, key, value string) {
		t.Helper()
		if err := db.Write(t.Context(), func(tx *store.Tx) error {
			return putUser(t.Context(), tx, id, key, jsontext.Value(value))
		}); err != nil {
			t.Fatal(err)
		}
	}
	const unset, glass, noir, customGlass, formerCustom = 1, 2, 3, 4, 5
	put(unset, keyStartPage, `"workspaces"`)
	put(glass, keyTheme, `"glass"`)
	put(noir, keyTheme, `"noir"`)
	for _, id := range []int64{customGlass, formerCustom} {
		if _, err := s.SaveTheme(t.Context(), id, custom); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Update(t.Context(), formerCustom, Changes{Theme: new("glass")}); err != nil {
		t.Fatal(err)
	}
	check := func(when string, want map[int64]string) {
		t.Helper()
		for id, theme := range want {
			if u, err := s.User(t.Context(), id); err != nil || u.Theme+"/"+u.CustomTheme != theme {
				t.Errorf("%s: account %d has %s/%s, want %s (%v)", when, id, u.Theme, u.CustomTheme, theme, err)
			}
		}
	}

	if n, err := s.AdoptDefaultTheme(t.Context()); err != nil || n != 2 {
		t.Fatalf("first start: %d %v", n, err)
	}
	check("first start", map[int64]string{unset: "volt/", glass: "volt/", noir: "noir/", customGlass: "glass/aaaaaaaa", formerCustom: "volt/"})
	if u, _ := s.User(t.Context(), unset); u.StartPage != "workspaces" {
		t.Errorf("start page %q", u.StartPage)
	}
	if app, err := s.App(t.Context()); err != nil || len(app.MaterialisedSettings()) != 0 {
		t.Errorf("the switch shows up as a derived setting: %v", err)
	}

	if _, err := s.Update(t.Context(), glass, Changes{Theme: new("glass")}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AdoptDefaultTheme(t.Context()); err != nil || n != 0 {
		t.Fatalf("second start: %d %v", n, err)
	}
	check("second start", map[int64]string{glass: "glass/", noir: "noir/"})
}
