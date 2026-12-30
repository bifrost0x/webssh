package hosts

import "testing"

func TestServiceOfImage(t *testing.T) {
	for ref, want := range map[string]string{
		"nextcloud:31":                          "nextcloud",
		"ghcr.io/Paperless-NGX/paperless-ngx:2": "paperless",
		"jc21/nginx-proxy-manager:latest":       "nginxproxymanager",
		"postgres:17":                           "postgresql",
		"registry.example/postgres-exporter:1":  "",
		"":                                      "",
	} {
		if got := ServiceOfImage(ref); got != want {
			t.Errorf("%q: %q, want %q", ref, got, want)
		}
	}
}
