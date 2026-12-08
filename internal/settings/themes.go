package settings

import (
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/store"
)

// Custom themes are copies of a built-in theme with colours of their own.
// The account keeps them in custom_themes and the id of the one in use in
// custom_theme. The theme setting always names the built-in theme it
// started from, so a release without custom themes shows that one.
const (
	// CustomThemeLimit bounds the themes of one account.
	CustomThemeLimit     = 20
	customThemeNameLimit = 40
)

// ThemeColours are the colours of a custom theme; the style sheets derive
// every other tone from them.
var ThemeColours = []string{
	"background", "surface", "panel", "border", "text", "text_secondary", "accent", "success", "warning", "danger",
	"term_background", "term_foreground", "term_cursor", "term_selection",
	"term_black", "term_red", "term_green", "term_yellow", "term_blue", "term_magenta", "term_cyan", "term_white",
	"term_bright_black", "term_bright_red", "term_bright_green", "term_bright_yellow",
	"term_bright_blue", "term_bright_magenta", "term_bright_cyan", "term_bright_white",
}

var customThemeID = regexp.MustCompile(`^[a-z0-9]{8,32}$`)

// CustomTheme is one theme of an account.
type CustomTheme struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Base    string            `json:"base"`
	Colours map[string]string `json:"colors"`
}

// valid allows the zero-width joiners in a name: emoji and some scripts
// need them.
func (t CustomTheme) valid() bool {
	if !customThemeID.MatchString(t.ID) || !in(Themes, t.Base) || len(t.Colours) != len(ThemeColours) {
		return false
	}
	if t.Name == "" || t.Name != strings.TrimSpace(t.Name) || utf8.RuneCountInString(t.Name) > customThemeNameLimit ||
		strings.ContainsFunc(t.Name, func(r rune) bool { return !unicode.IsPrint(r) && r != '\u200c' && r != '\u200d' }) {
		return false
	}
	for _, name := range ThemeColours {
		if !appearanceColour.MatchString(t.Colours[name]) {
			return false
		}
	}
	return true
}

// knownThemes keeps the usable themes of a stored list. Entries of a later
// release are dropped on read instead of making the settings unreadable.
// The next save of a theme then removes them, so a later format needs a
// settings key of its own to survive the way back to this release.
func knownThemes(v jsontext.Value) []CustomTheme {
	items, _ := asArray(v)
	var kept []CustomTheme
	for _, item := range items {
		var t CustomTheme
		if json.Unmarshal(item, &t) == nil && t.valid() && themeIndex(kept, t.ID) < 0 && len(kept) < CustomThemeLimit {
			kept = append(kept, t)
		}
	}
	return kept
}

func themeIndex(themes []CustomTheme, id string) int {
	return slices.IndexFunc(themes, func(t CustomTheme) bool { return t.ID == id })
}

// activeTheme is the id of the custom theme in use, "" without one. A
// release without custom themes changes only the theme; its choice counts.
func activeTheme(u User, id string) string {
	if i := themeIndex(u.CustomThemes, id); i >= 0 && u.CustomThemes[i].Base == u.Theme {
		return id
	}
	return ""
}

// SaveTheme adds or replaces a custom theme and puts it to use.
func (s *Service) SaveTheme(ctx context.Context, userID int64, t CustomTheme) (User, error) {
	if userID <= 0 || !t.valid() {
		return User{}, invalid(msgInvalidTheme)
	}
	return s.changeThemes(ctx, userID, func(u User) (themes []CustomTheme, active, theme string, err error) {
		themes = u.CustomThemes
		if i := themeIndex(themes, t.ID); i >= 0 {
			themes[i] = t
		} else if len(themes) >= CustomThemeLimit {
			return nil, "", "", fault.New(fault.Conflict, msgTooManyThemes)
		} else {
			themes = append(themes, t)
		}
		return themes, t.ID, t.Base, nil
	})
}

// DeleteTheme removes a custom theme. If it was in use, the account
// returns to the built-in theme it started from. An unknown id is not an
// error: the theme is gone either way.
func (s *Service) DeleteTheme(ctx context.Context, userID int64, id string) (User, error) {
	return s.changeThemes(ctx, userID, func(u User) (themes []CustomTheme, active, theme string, err error) {
		themes = slices.DeleteFunc(u.CustomThemes, func(t CustomTheme) bool { return t.ID == id })
		active = u.CustomTheme
		if active == id {
			active = ""
		}
		return themes, active, u.Theme, nil
	})
}

func (s *Service) changeThemes(ctx context.Context, userID int64, change func(User) ([]CustomTheme, string, string, error)) (User, error) {
	var u User
	err := s.db.Write(ctx, func(tx *store.Tx) error {
		before, err := readUser(ctx, tx, userID)
		if err != nil {
			return err
		}
		themes, active, theme, err := change(before)
		if err != nil {
			return err
		}
		list, err := json.Marshal(themes, json.Deterministic(true))
		if err != nil {
			return err
		}
		for key, v := range map[string]jsontext.Value{
			keyCustomThemes: list, keyCustomTheme: marshalValue(active), keyTheme: marshalValue(theme),
		} {
			if err := putUser(ctx, tx, userID, key, v); err != nil {
				return err
			}
		}
		u, err = readUser(ctx, tx, userID)
		return err
	})
	if err != nil {
		return User{}, storageFault(err)
	}
	return u, nil
}

// chooseTheme runs in the transaction of Update, before the other changes
// are stored. Choosing a custom theme also stores the built-in one it
// started from; choosing a built-in theme puts the custom one out of use.
func chooseTheme(ctx context.Context, tx *store.Tx, userID int64, c Changes) error {
	if c.CustomTheme == nil {
		if c.Theme == nil {
			return nil
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM settings_user WHERE user_id = ? AND key = ?`, userID, keyCustomTheme)
		return err
	}
	u, err := readUser(ctx, tx, userID)
	if err != nil {
		return err
	}
	i := themeIndex(u.CustomThemes, *c.CustomTheme)
	if i < 0 {
		return invalid(msgInvalidTheme)
	}
	return putUser(ctx, tx, userID, keyTheme, marshalValue(u.CustomThemes[i].Base))
}
