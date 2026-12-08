package settings

import (
	"context"
	json "encoding/json/v2"
	"net/http"

	"github.com/bifrost0x/webssh/internal/principal"
)

// themeSave answers PUT /api/account/themes/{id} with the saved themes.
func (h *HTTP) themeSave(ctx context.Context, p principal.Principal, r *http.Request) (any, error) {
	body, err := readObject(r, msgNothingToChange)
	if err != nil {
		return nil, err
	}
	t := CustomTheme{ID: r.PathValue("id")}
	for name, v := range body {
		switch name {
		case "name":
			t.Name, _ = asString(v)
		case "base":
			t.Base, _ = asString(v)
		case "colors":
			err = json.Unmarshal(v, &t.Colours)
		default:
			return nil, invalid(msgInvalidTheme)
		}
		if err != nil {
			return nil, invalid(msgInvalidTheme)
		}
	}
	u, err := h.Settings.SaveTheme(ctx, p.UserID, t)
	return themesAnswer(u, err)
}

// themeDelete answers DELETE /api/account/themes/{id} with the themes left.
func (h *HTTP) themeDelete(ctx context.Context, p principal.Principal, r *http.Request) (any, error) {
	u, err := h.Settings.DeleteTheme(ctx, p.UserID, r.PathValue("id"))
	return themesAnswer(u, err)
}

func themesAnswer(u User, err error) (any, error) {
	if err != nil {
		return nil, saveFault(err, msgSettingsNotSaved)
	}
	themes := u.CustomThemes
	if themes == nil {
		themes = []CustomTheme{}
	}
	return map[string]any{"theme": u.Theme, "custom_theme": u.CustomTheme, "custom_themes": themes}, nil
}
