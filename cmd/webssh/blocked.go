package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strings"

	"github.com/bifrost0x/webssh/internal/httpapi"
	"github.com/bifrost0x/webssh/internal/migrate/legacy"
)

// blockedStop reports a STOP of the start-up check that leaves the server
// reachable with an explanation instead of ending the process: the 3.3
// data changed after the migration (S3, legacy_changed) or cannot be read
// (legacy_unreadable, usually the owner of the data directory). Ending
// the process there makes a container restart in a loop, and the browser
// shows only a proxy error. Nothing is migrated or changed and no lock is
// held: the operator decides with `migrate --replace` or the way back, or
// corrects the owner.
func blockedStop(err error) (*legacy.StopError, bool) {
	stop, ok := errors.AsType[*legacy.StopError](err)
	if !ok || (stop.Code != legacy.CodeLegacyChanged && stop.Code != legacy.CodeUnreadable) {
		return nil, false
	}
	return stop, true
}

const blockedStyle = `body{font-family:system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem;line-height:1.5;color:#1d2433}` +
	`pre{background:#f1f3f7;padding:.75rem 1rem;border-radius:6px;overflow-x:auto}code{font-size:.95em}`

var (
	blockedCSP = "default-src 'none'; style-src 'sha256-" + styleHash(blockedStyle) + "'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

	blockedPage = template.Must(template.New("blocked").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>WebSSH is not started</title>
<style>{{.Style}}</style>
</head>
<body>
<h1>WebSSH is not started</h1>
{{if .Unreadable}}<p>WebSSH 3.4 cannot read the 3.3 data in the data directory, so it cannot check whether the data changed after
it was migrated. It does not start until it can. Nothing has been changed.</p>
<h2>Check the owner and the permissions</h2>
<p>The data directory and every file in it must be readable by the user WebSSH runs as, the <code>PUID</code> and
<code>PGID</code> of the container (for example 99:100 on Unraid). The server log names the file that could not be read.
Correct the owner or the permissions, then start WebSSH again:</p>
<pre><code>docker compose restart webssh</code></pre>
{{else}}<p>The 3.3 data in the data directory changed after it was migrated to 3.4, most likely because WebSSH 3.3 ran on it again.
WebSSH 3.4 does not start on it, so that neither the 3.3 changes nor the 3.4 data are lost. Nothing has been changed.</p>
<h2>Take over the 3.3 data again</h2>
<p>This migrates the 3.3 data once more. The current 3.4 database is kept as a verified backup in <code>DATA_DIR/go/</code>;
changes made in 3.4 before the way back are replaced.</p>
<pre><code>docker compose stop webssh
docker compose run --rm webssh migrate --replace
docker compose up -d</code></pre>
<p>Without Docker Compose: stop WebSSH, run <code>webssh migrate --replace</code> with the same configuration, and start it again.</p>
<h2>Or stay on 3.3</h2>
<p>Start the 3.3 image (<code>ghcr.io/bifrost0x/webssh:3.3</code> or a pinned 3.3.x tag) with the same volumes.</p>
<p>The guide "Upgrading from 3.3" in the WebSSH Wiki, section "Starting 3.4 again after the way back", describes both ways. {{end}}The server log names the state as <code>{{.Code}}</code>.</p>
</body>
</html>
`))
)

func styleHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// blockedHandler answers every request while the start is blocked:
// /health 200 (the process serves HTTP), /ready 503 not_ready with the
// stop code, so the image health check reports the container unhealthy,
// and everything else 503 with the explanation, as a page for browsers
// and as JSON for API clients.
func blockedHandler(stop *legacy.StopError, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpapi.BoundAnswer(w, r, log)
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		switch {
		case strings.HasSuffix(r.URL.Path, "/health"):
			writeBlockedJSON(w, http.StatusOK, `{"status":"ok"}`)
		case strings.HasSuffix(r.URL.Path, "/ready"):
			writeBlockedJSON(w, http.StatusServiceUnavailable, `{"status":"not_ready","failed":["`+stop.Code+`"]}`)
		case strings.Contains(r.Header.Get("Accept"), "text/html"):
			h.Set("Content-Security-Policy", blockedCSP)
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			if r.Method != http.MethodHead {
				_ = blockedPage.Execute(w, struct {
					Style      template.CSS
					Code       string
					Unreadable bool
				}{template.CSS(blockedStyle), stop.Code, stop.Code == legacy.CodeUnreadable}) // a constant of this file
			}
		case stop.Code == legacy.CodeUnreadable:
			writeBlockedJSON(w, http.StatusServiceUnavailable, `{"success":false,"code":"`+stop.Code+`",`+
				`"error":"WebSSH 3.4 cannot read the 3.3 data in the data directory and is not started. `+
				`Make the data directory readable by the user WebSSH runs as (PUID/PGID), then start it again."}`)
		default:
			writeBlockedJSON(w, http.StatusServiceUnavailable, `{"success":false,"code":"`+stop.Code+`",`+
				`"error":"The 3.3 data changed after the migration to 3.4; WebSSH 3.4 is not started. `+
				`Run 'webssh migrate --replace' (docker compose run --rm webssh migrate --replace) or go back to 3.3."}`)
		}
	})
}

func writeBlockedJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}
