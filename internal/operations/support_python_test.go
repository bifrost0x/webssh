package operations

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bifrost0x/webssh/internal/oracletest"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/principal/principaltest"
)

type supportCase struct {
	Body         string          `json:"body"`
	Admin        bool            `json:"admin"`
	HTTPS        bool            `json:"https"`
	Features     map[string]bool `json:"features"`
	Failed       []string        `json:"failed"`
	Profile      string          `json:"profile"`
	Blocked      bool            `json:"blocked"`
	SecureCookie bool            `json:"secure_cookie"`
}

type caseFacts struct{ c supportCase }

func (f caseFacts) Version() string { return "test" }
func (f caseFacts) ReadinessFailures(context.Context) []string {
	return f.c.Failed
}
func (f caseFacts) Features(context.Context) map[string]bool { return f.c.Features }
func (f caseFacts) Deployment() SupportDeployment {
	return SupportDeployment{Profile: f.c.Profile, SecureCookie: f.c.SecureCookie, InternalSSHBlocked: f.c.Blocked}
}

var supportCases = []supportCase{
	{Body: `{}`, Profile: "homelab", Features: map[string]bool{}},
	{Body: `{"area":"files","reference":"SMB-ABCDEF123456"}`, Admin: true, HTTPS: true, Profile: "production",
		Blocked: true, SecureCookie: true, Features: map[string]bool{"smb": true, "tmux": true, "passkey": true, "ldap": true}},
	{Body: `{"area":"sign_in"}`, Admin: true, Profile: "staging", Failed: []string{"database", "other", "maintenance"},
		Features: map[string]bool{"automation": true, "saved_passwords": true, "totp": true, "oidc": true, "recovery": true}},
	{Body: `{"area":"ssh","reference":""}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `{"area":"nope"}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `{"area":"files","reference":"SMB-abcdef123456"}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `{"area":"files","reference":"SMB-ABCDEF1234567"}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `{"area":"files","extra":1}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `{"area":5}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `{"reference":null}`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `[]`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: `"general"`, Features: map[string]bool{}, Profile: "homelab"},
	{Body: ``, Features: map[string]bool{}, Profile: "homelab"},
}

// The report has the shape, members, filters and refusals of the Python
// release for the same facts (recorded in
// testdata/python_support_report.json).
func TestSupportReportMatchesPython(t *testing.T) {
	type answer struct {
		Status int            `json:"status"`
		Body   map[string]any `json:"body"`
	}
	rec := oracletest.Open(t, "testdata/python_support_report.json")
	want := oracletest.Answer[[]answer](t, rec, "create_support_report", supportCases)
	for i, c := range supportCases {
		h := &SupportHTTP{Facts: caseFacts{c}, HTTPS: func(*http.Request) bool { return c.HTTPS },
			Now: func() time.Time { return time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC) }}
		mux := http.NewServeMux()
		h.Register(mux)
		p := principaltest.User(5)
		p.IsAdmin = c.Admin
		r := httptest.NewRequest(http.MethodPost, "/api/account/support-report", strings.NewReader(c.Body))
		r = r.WithContext(principal.With(r.Context(), p))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if g, ok := got["generated_at"].(string); w.Code == 200 && (!ok || g != "2026-11-27T09:00:00+00:00") {
			t.Errorf("case %d: generated_at %v", i, got["generated_at"])
		}
		delete(got, "generated_at")
		delete(got, "version")
		gb, _ := json.Marshal(got, json.Deterministic(true))
		wb, _ := json.Marshal(want[i].Body, json.Deterministic(true))
		if w.Code != want[i].Status || string(gb) != string(wb) {
			t.Errorf("case %d %s:\n got %d %s\nwant %d %s", i, c.Body, w.Code, gb, want[i].Status, wb)
		}
		if w.Code == 200 && !isSortedObject(w.Body.Bytes()) {
			t.Errorf("case %d: members not in the sorted order of jsonify: %s", i, w.Body.Bytes())
		}
	}
}

// isSortedObject reports whether the top-level members come in sorted
// order, as Flask's jsonify sends them.
func isSortedObject(b []byte) bool {
	var keys []string
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	rest := string(b)
	for k := range m {
		keys = append(keys, k)
	}
	last := -1
	for _, k := range sortedStrings(keys) {
		i := strings.Index(rest, `"`+k+`":`)
		if i < last {
			return false
		}
		last = i
	}
	return true
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
