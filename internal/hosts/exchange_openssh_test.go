package hosts

import (
	json "encoding/json/v2"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type openSSHRow struct {
	Name     string   `json:"name"`
	Blocked  bool     `json:"blocked"`
	Warnings []string `json:"warnings"`
}

type openSSHAnswer struct {
	Warnings []string     `json:"warnings"`
	Rows     []openSSHRow `json:"records"`
}

const needsUser = "Choose an SSH username before importing."

// openSSHPerBlockAnswers are the answers of the cases of the 3.3 corpus
// where the preview deliberately differs (exchange_oracle_test.go).
var openSSHPerBlockAnswers = map[string]openSSHAnswer{
	"openssh-pattern": {
		Warnings: []string{"Line 1: Host *.lan was skipped because patterns are not imported."},
		Rows:     []openSSHRow{{Name: "real", Warnings: []string{needsUser}}},
	},
	"openssh-negated-pattern": {
		Warnings: []string{"Line 1: Host !bad good was skipped because patterns are not imported."},
	},
	"openssh-global-first": {
		Warnings: []string{"Line 1: settings outside a Host block were skipped."},
		Rows: []openSSHRow{{Name: "a", Blocked: true, Warnings: []string{needsUser,
			"Line 1: settings outside a Host block may change this host and are not imported."}}},
	},
	"openssh-match": {
		Warnings: []string{"Line 3: Match host a was skipped because Match blocks are not imported."},
		Rows: []openSSHRow{{Name: "a", Blocked: true, Warnings: []string{needsUser,
			"Line 3: Match host a may change this host and is not imported."}}},
	},
	"openssh-proxycommand": {
		Rows: []openSSHRow{{Name: "p", Blocked: true, Warnings: []string{needsUser, "Line 3: ProxyCommand is not supported."}}},
	},
	"openssh-forward": {
		Rows: []openSSHRow{{Name: "f", Blocked: true, Warnings: []string{needsUser, "Line 3: LocalForward is not supported."}}},
	},
	"openssh-two-values": {
		Rows: []openSSHRow{{Name: "w", Blocked: true, Warnings: []string{needsUser, "Line 2: HostName needs exactly one value."}}},
	},
	"openssh-overlap": {
		Rows: []openSSHRow{
			{Name: "w", Blocked: true, Warnings: []string{needsUser, "This host is defined in more than one Host block."}},
			{Name: "W", Blocked: true, Warnings: []string{needsUser, "This host is defined in more than one Host block."}},
		},
	},
	"openssh-overlap-fold": {
		Warnings: []string{"Line 1: Host straße was skipped because the name is not supported."},
	},
	"openssh-unicode-alias": {
		Warnings: []string{"Line 1: Host café was skipped because the name is not supported."},
	},
	"openssh-host-no-alias": {
		Warnings: []string{"Line 1: Host without a name was skipped."},
	},
	"openssh-long-alias": {
		Warnings: []string{"Line 1: Host " + strings.Repeat("a", 75) + "… was skipped because the name is not supported."},
	},
	"openssh-nbsp": {
		Rows: []openSSHRow{{Name: "w", Blocked: true, Warnings: []string{needsUser, "Line 2: HostName w.test is not supported."}}},
	},
	"openssh-many-warnings": {
		Rows: func() []openSSHRow {
			rows := make([]openSSHRow, 12)
			for i := range rows {
				rows[i] = openSSHRow{Name: "h" + itoa(i), Blocked: true,
					Warnings: []string{needsUser, "Line " + itoa(3*i+3) + ": Bogus" + itoa(i) + " is not supported."}}
			}
			return rows
		}(),
	},
}

func checkOpenSSHAnswer(t *testing.T, rec *httptest.ResponseRecorder, want openSSHAnswer) {
	t.Helper()
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got openSSHAnswer
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	normalize := func(a *openSSHAnswer) {
		if a.Warnings == nil {
			a.Warnings = []string{}
		}
		if a.Rows == nil {
			a.Rows = []openSSHRow{}
		}
	}
	normalize(&got)
	normalize(&want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func previewAnswer(t *testing.T, source string) openSSHAnswer {
	t.Helper()
	p, err := previewOpenSSH(source, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := openSSHAnswer{Warnings: p.Warnings}
	for _, raw := range p.Records {
		var row openSSHRow
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

// A typical ~/.ssh/config imports its concrete hosts: connection tuning is
// reported and left out, and only the hosts a skipped block with routing or
// authentication settings may change are blocked.
func TestOpenSSHPreviewPerBlock(t *testing.T) {
	source := strings.Join([]string{
		"Host web",                // 1
		" HostName web.test",      // 2
		" User deploy",            // 3
		" IdentitiesOnly yes",     // 4
		"Host db.lan",             // 5
		" User postgres",          // 6
		"Host tunnel",             // 7
		" HostName t.test",        // 8
		" User u",                 // 9
		" LocalCommand echo x",    // 10
		"Host *.lan !skip.lan",    // 11
		" ProxyJump bastion",      // 12
		"Host skip.lan",           // 13
		" User u",                 // 14
		"Host *",                  // 15
		" ServerAliveInterval 60", // 16
		" AddKeysToAgent yes",     // 17
	}, "\n")
	got := previewAnswer(t, source)
	want := openSSHAnswer{
		Warnings: []string{
			"Line 11: Host *.lan !skip.lan was skipped because patterns are not imported.",
			"Line 15: Host * was skipped because patterns are not imported.",
		},
		Rows: []openSSHRow{
			{Name: "web", Warnings: []string{"Line 4: IdentitiesOnly is not imported."}},
			{Name: "db.lan", Blocked: true, Warnings: []string{"Line 11: Host *.lan !skip.lan may change this host and is not imported."}},
			{Name: "tunnel", Blocked: true, Warnings: []string{"Line 10: LocalCommand is not supported."}},
			{Name: "skip.lan"},
		},
	}
	for i := range want.Rows {
		if want.Rows[i].Warnings == nil {
			want.Rows[i].Warnings = []string{}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

// A skipped block applies wherever it stands, also to hosts above it.
func TestOpenSSHPreviewSkippedBlockAppliesToEarlierHosts(t *testing.T) {
	got := previewAnswer(t, "Host a1\n User u\nHost bb\n User u\nHost a?\n ProxyCommand nc %h %p\n")
	if !got.Rows[0].Blocked || got.Rows[1].Blocked {
		t.Fatalf("%+v", got.Rows)
	}
	if want := "Line 5: Host a? may change this host and is not imported."; got.Rows[0].Warnings[0] != want {
		t.Fatalf("%q", got.Rows[0].Warnings)
	}
}

// The import stores the supported hosts of a document with an unsupported
// block and refuses a blocked one.
func TestOpenSSHImportSkipsUnsupportedBlocks(t *testing.T) {
	_, _, mux := importService(t)
	source, _ := json.Marshal("Host ok\n HostName ok.test\n User u\nHost bad\n HostName bad.test\n User u\n ProxyCommand nc %h %p\nMatch all\n ServerAliveInterval 5\n")
	rec := call(t, mux, "POST", "/api/profiles/exchange", `{"format":"openssh","source":`+string(source)+`,"selections":[{"index":0}]}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"imported"`) {
		t.Fatalf("import: %d %s", rec.Code, rec.Body.String())
	}
	rec = call(t, mux, "POST", "/api/profiles/exchange", `{"format":"openssh","source":`+string(source)+`,"selections":[{"index":1}]}`)
	if rec.Code == 200 && strings.Contains(rec.Body.String(), `"imported"`) {
		t.Fatalf("blocked host imported: %s", rec.Body.String())
	}
}

func TestMatchHostPatterns(t *testing.T) {
	for _, c := range []struct {
		host     string
		patterns []string
		want     bool
	}{
		{"web", []string{"*"}, true},
		{"db.lan", []string{"*.lan"}, true},
		{"db.lan", []string{"*.LAN"}, true},
		{"skip.lan", []string{"*.lan", "!skip.lan"}, false},
		{"skip.lan", []string{"!skip.lan"}, false},
		{"web", []string{"!skip.lan"}, false},
		{"ab", []string{"a?"}, true},
		{"abc", []string{"a?"}, false},
		{"axxbxxc", []string{"a*b*c"}, true},
		{"axxbxx", []string{"a*b*c"}, false},
		{"web", nil, false},
		// A negated pattern excludes only in its own case, as in OpenSSH.
		{"prod", []string{"*", "!PROD"}, true},
		{"Prod", []string{"*", "!prod"}, true},
		{"prod", []string{"*", "!prod"}, false},
		{"Prod", []string{"*", "!Prod"}, false},
	} {
		if got := newHostMatcher().matchList(c.host, hostPatterns(c.patterns)); got != c.want {
			t.Errorf("%s %v: %v", c.host, c.patterns, got)
		}
	}
}

// previewTimeBudget bounds the crafted previews below. They finish in well
// under a second with -race; the margin keeps a loaded runner from failing
// them. The row and warning counts each test checks catch a lost bound too.
const previewTimeBudget = 5 * time.Second

// A crafted document with many backtracking patterns against long aliases
// stays cheap: the pattern work is bounded and, once the bound is spent,
// the remaining hosts are blocked instead of imported.
func TestOpenSSHPreviewBoundsPatternWork(t *testing.T) {
	var b strings.Builder
	for i := range exchangeMaxRecords {
		fmt.Fprintf(&b, "Host %s%03d\n User u\n", strings.Repeat("a", 125), i)
	}
	b.WriteString("Host")
	for b.Len() < 500<<10 {
		b.WriteString(" *" + strings.Repeat("a", 60) + "b")
	}
	b.WriteString("\n ProxyCommand nc %h %p\n")
	start := time.Now()
	got := previewAnswer(t, b.String())
	if elapsed := time.Since(start); elapsed > previewTimeBudget {
		t.Fatalf("preview took %v", elapsed)
	}
	if len(got.Rows) != exchangeMaxRecords || !got.Rows[len(got.Rows)-1].Blocked {
		t.Fatalf("rows %d, last %+v", len(got.Rows), got.Rows[len(got.Rows)-1])
	}
}

func TestHostMatcherFailsClosedWithoutBudget(t *testing.T) {
	m := &hostMatcher{}
	sec := openSSHSection{kind: sectionHost, args: []string{"!web"}, patterns: []string{"!web"}}
	if !m.mayApply(sec, "web") {
		t.Fatal("an unevaluated pattern list must count as applying")
	}
	if newHostMatcher().mayApply(sec, "web") || newHostMatcher().mayApply(sec, "db") {
		t.Fatal("a lone negated pattern applies to no host")
	}
}

// A negated pattern in another case does not exclude a host: OpenSSH
// still applies the block, so the host is blocked, not imported without
// its routing.
func TestOpenSSHPreviewNegationKeepsItsCase(t *testing.T) {
	got := previewAnswer(t, "Host prod\n HostName prod.test\n User u\nHost * !PROD\n ProxyJump bastion\n")
	if len(got.Rows) != 1 || !got.Rows[0].Blocked {
		t.Fatalf("%+v", got.Rows)
	}
	got = previewAnswer(t, "Host prod\n HostName prod.test\n User u\nHost * !prod\n ProxyJump bastion\n")
	if len(got.Rows) != 1 || got.Rows[0].Blocked {
		t.Fatalf("%+v", got.Rows)
	}
	got = previewAnswer(t, "Host Prod\n HostName prod.test\n User u\nHost * !prod\n ProxyJump bastion\n")
	if len(got.Rows) != 1 || !got.Rows[0].Blocked {
		t.Fatalf("%+v", got.Rows)
	}
}

// Many skipped blocks that apply to every host keep the preview linear and
// its answer small: each row lists a bounded number of warnings and one
// line that says more were left out, and the document lists a bounded
// number of skipped blocks.
func TestOpenSSHPreviewBoundsWarnings(t *testing.T) {
	var b strings.Builder
	for i := range exchangeMaxRecords {
		fmt.Fprintf(&b, "Host h%03d\n User u\n", i)
	}
	for b.Len() < 512<<10 {
		b.WriteString("Host *\nUser x\n")
	}
	start := time.Now()
	p, err := previewOpenSSH(b.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > previewTimeBudget {
		t.Fatalf("preview took %v", elapsed)
	}
	size := 0
	for _, r := range p.Records {
		size += len(r)
	}
	for _, w := range p.Warnings {
		size += len(w)
	}
	if size > 512<<10 {
		t.Fatalf("answer has %d bytes", size)
	}
	if len(p.Warnings) != openSSHMaxWarnings+1 || !strings.HasSuffix(p.Warnings[openSSHMaxWarnings], "more skipped blocks are not listed.") {
		t.Fatalf("%d warnings, last %q", len(p.Warnings), p.Warnings[len(p.Warnings)-1])
	}
	got := previewAnswer(t, b.String())
	for _, row := range got.Rows {
		if !row.Blocked || len(row.Warnings) != openSSHMaxRowWarnings+1 || row.Warnings[openSSHMaxRowWarnings] != openSSHMoreRowWarnings {
			t.Fatalf("%s: blocked %v, %d warnings", row.Name, row.Blocked, len(row.Warnings))
		}
	}
}

// A literal block with many unsupported keywords is bounded the same way
// and stays blocked.
func TestOpenSSHPreviewBoundsBlockNotes(t *testing.T) {
	var b strings.Builder
	b.WriteString("Host a b c\n User u\n")
	for b.Len() < 512<<10 {
		b.WriteString(" ProxyCommand x\n")
	}
	start := time.Now()
	got := previewAnswer(t, b.String())
	if elapsed := time.Since(start); elapsed > previewTimeBudget {
		t.Fatalf("preview took %v", elapsed)
	}
	if len(got.Rows) != 3 {
		t.Fatalf("%d rows", len(got.Rows))
	}
	for _, row := range got.Rows {
		if !row.Blocked || len(row.Warnings) != openSSHMaxRowWarnings+1 {
			t.Fatalf("%s: blocked %v, %d warnings", row.Name, row.Blocked, len(row.Warnings))
		}
	}
}

// A row whose list is full is still blocked by a later skipped block.
func TestOpenSSHPreviewBlocksAfterFullList(t *testing.T) {
	var b strings.Builder
	b.WriteString("Host a\n User u\n")
	for range openSSHMaxRowWarnings + 5 {
		b.WriteString(" IdentitiesOnly yes\n")
	}
	b.WriteString("Host *\n ProxyJump bastion\n")
	got := previewAnswer(t, b.String())
	if len(got.Rows) != 1 || !got.Rows[0].Blocked || got.Rows[0].Warnings[openSSHMaxRowWarnings] != openSSHMoreRowWarnings {
		t.Fatalf("%+v", got.Rows)
	}
}
