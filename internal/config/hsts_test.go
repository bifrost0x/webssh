package config

import "testing"

func TestHSTSSettings(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{nil, ""},
		{map[string]string{"HSTS_MAX_AGE": "0"}, "max-age=0"},
		{map[string]string{"HSTS_MAX_AGE": "600"}, "max-age=600; includeSubDomains"},
		{map[string]string{"HSTS_INCLUDE_SUBDOMAINS": "false"}, "max-age=31536000"},
	} {
		cfg, _ := mustLoad(t, c.env)
		if cfg.Cookies.HSTS != c.want {
			t.Errorf("%v: HSTS %q, want %q", c.env, cfg.Cookies.HSTS, c.want)
		}
	}
	if err := loadErr(t, map[string]string{"HSTS_MAX_AGE": "-1"}); err.Variable != "HSTS_MAX_AGE" {
		t.Fatalf("negative max-age accepted: %v", err)
	}
}
