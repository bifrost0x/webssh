package servicemap

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The part of the program that lists a directory, run by every shell there
// is: what it does not read it names.
func TestCollectTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs links and a POSIX shell")
	}
	_, rest, ok := strings.Cut(Program, "\ntotal=0\n")
	part, _, end := strings.Cut(rest, "\nif [ -d /etc/nginx ]; then\n")
	if !ok || !end {
		t.Fatal("the program changed its order")
	}
	dir := t.TempDir()
	for name, text := range map[string]string{"a b.conf": "x 1;", "secret.conf": "never;", "ssl/key.pem": "never;", "1/2/3/4/deep.conf": "x;", "sites/real": "y 2;"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "sites/real"), filepath.Join(dir, "sites/link")); err != nil {
		t.Fatal(err)
	}
	// A link to a key and a name with a line break lead nowhere.
	for name, target := range map[string]string{"sites/key": "ssl/key.pem", "sites/kernel": "/proc/version"} {
		if !filepath.IsAbs(target) {
			target = filepath.Join(dir, target)
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "x\n", "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x\n", "etc", "hostname"), []byte("never;"), 0o600); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(filepath.Join(dir, "1"), current); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "1", "site"), []byte("z 3;"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "quote() { sed 's/^/|/'; }\ntotal=0\n" + part + "\ntree x \"$1\" /shown -H 4\ntree x \"$1/sites\" /again -L 4\ntree x \"$2\" /mounted -H 4\nprintf '%s\\n' \"$files\"\n"
	want := strings.Join([]string{"@root /shown", "@file /shown/a b.conf", "|x 1;", "@eof", "@file /shown/sites/real", "|y 2;", "@eof",
		"@skip name", "@file /shown/1/site", "|z 3;", "@eof",
		"@left /shown/secret.conf", "@left /shown/sites/link", "@left /shown/sites/key", "@left /shown/sites/kernel", "@left /shown/ssl/", "@left /shown/1/2/3/4/",
		"@root /again", "@file /again/link", "|y 2;", "@eof", "@file /again/real", "|y 2;", "@eof", "@left /again/key", "@left /again/kernel",
		"@root /mounted", "@file /mounted/site", "|z 3;", "@eof", "@file /mounted/2/3/4/deep.conf", "|x;", "@eof", "7"}, "\n")
	ran := 0
	for _, shell := range [][]string{{"sh"}, {"dash"}, {"bash"}, {"busybox", "sh"}} {
		if _, err := exec.LookPath(shell[0]); err != nil {
			continue
		}
		ran++
		out, err := exec.CommandContext(t.Context(), shell[0], append(shell[1:], "-c", script, "sh", dir, current)...).CombinedOutput() //nolint:gosec // fixed shells
		if err != nil {
			t.Fatalf("%v: %v\n%s", shell, err, out)
		}
		var got []string
		for line := range strings.SplitSeq(string(out), "\n") {
			if line != "" {
				got = append(got, line)
			}
		}
		// The order within a directory is that of the file system.
		if strings.Join(slices.Sorted(slices.Values(got)), "\n") != strings.Join(slices.Sorted(strings.SplitSeq(want, "\n")), "\n") {
			t.Errorf("%v\n%s\nwant\n%s", shell, strings.Join(got, "\n"), want)
		}
	}
	if ran == 0 {
		t.Skip("no shell")
	}
}

// Many UDP ports push out no TCP port, and a cut list says so.
func TestCollectPorts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	_, rest, ok := strings.Cut(Program, "\nbegin ports\n")
	part, _, end := strings.Cut(rest, "\n# Socket files")
	if !ok || !end {
		t.Fatal("the program changed its order")
	}
	// ss is a function here; timeout runs it without a limit.
	script := `quote() { sed 's/^/|/'; }
end() { printf '\n@end %s %s\n' "$1" "$2"; }
have() { :; }
timeout() { shift; "$@"; }
ss() {
  echo 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port'
  awk -v n="$count" 'BEGIN { for (i = 1; i <= n; i++) print "udp UNCONN 0 0 0.0.0.0:" i " 0.0.0.0:*" }'
  echo 'tcp LISTEN 0 1 127.0.0.1:3000 0.0.0.0:*'
}
count=$1
` + part
	for count, want := range map[string]Status{"3": StatusOK, "2500": StatusTruncated} {
		out, err := exec.CommandContext(t.Context(), "sh", "-c", script, "sh", count).CombinedOutput() //nolint:gosec // fixed shell
		if err != nil {
			t.Fatalf("%v\n%.500s", err, out)
		}
		r, _ := parseReport(mapMarker + "\n@begin ports\n" + string(out) + "@end map ok\n")
		got, status := parsePorts(r.sections["ports"])
		if status != want || !slices.ContainsFunc(got, func(l listener) bool { return l.proto == "tcp" && l.port == 3000 }) {
			t.Errorf("%s: %s with %d", count, status, len(got))
		}
	}
}

// runPart runs a part of the program with the files functions defined.
func runPart(t *testing.T, script string, args ...string) *section {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs links and a POSIX shell")
	}
	_, rest, ok := strings.Cut(Program, "\ntotal=0\n")
	part, _, end := strings.Cut(rest, "\nif [ -d /etc/nginx ]; then\n")
	if !ok || !end {
		t.Fatal("the program changed its order")
	}
	out, err := exec.CommandContext(t.Context(), "sh", append([]string{"-c", "quote() { sed 's/^/|/'; }\ntotal=0\n" + part + "\n" + script, "sh"}, args...)...).CombinedOutput() //nolint:gosec // fixed shell
	if err != nil {
		t.Fatalf("%v\n%.500s", err, out)
	}
	r, _ := parseReport(mapMarker + "\n@begin x\n" + string(out) + "@end x ok\n@end map ok\n")
	return r.sections["x"]
}

func put(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Every enabled site is read, however many are only available.
func TestCollectEnabledSitesFirst(t *testing.T) {
	dir := t.TempDir()
	for i := range 250 {
		name := "site" + itoa(i)
		put(t, filepath.Join(dir, "sites-available", name), "x;")
		if err := os.MkdirAll(filepath.Join(dir, "sites-enabled"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../sites-available/"+name, filepath.Join(dir, "sites-enabled", name)); err != nil {
			t.Fatal(err)
		}
	}
	s := runPart(t, `tree nginx "$1" /etc/nginx -L 4`, dir)
	enabled := 0
	for _, f := range s.files {
		if strings.HasPrefix(f.path, "/etc/nginx/sites-enabled/") {
			enabled++
		}
	}
	if enabled != 250 || s.skipped || !slices.Contains(s.left, "/etc/nginx/sites-available/") {
		t.Errorf("%d enabled, skipped %v, left %v", enabled, s.skipped, s.left)
	}
}

// Only names below the mounted directory say what is private.
func TestCollectBelowAPrivateDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private", "certs")
	put(t, filepath.Join(dir, "conf.d", "a.conf"), "x;")
	put(t, filepath.Join(dir, "conf.d", "ssl", "b.conf"), "never;")
	link := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(filepath.Join(dir, "conf.d"), link); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{filepath.Join(dir, "conf.d"), link} {
		s := runPart(t, `tree nginx "$1" /etc/nginx/conf.d -H 4`, from)
		if len(s.files) != 1 || s.files[0].path != "/etc/nginx/conf.d/a.conf" || !slices.Equal(s.left, []string{"/etc/nginx/conf.d/ssl/"}) {
			t.Errorf("%s: %+v", from, s)
		}
	}
}

// A name that was left out beyond the limit still leaves a gap.
func TestCollectNamesTheRest(t *testing.T) {
	dir := t.TempDir()
	for i := range 450 {
		put(t, filepath.Join(dir, itoa(i)+".bak"), "x")
	}
	if s := runPart(t, `tree nginx "$1" /etc/nginx -L 4`, dir); !s.skipped || len(s.left) != 400 {
		t.Errorf("skipped %v, %d left", s.skipped, len(s.left))
	}
}

// The mounts of other containers do not push out a configuration.
func TestCollectMounts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	_, rest, ok := strings.Cut(Program, "\nmounted() {\n")
	part, _, end := strings.Cut(rest, "\n}\n")
	if !ok || !end {
		t.Fatal("the program changed its order")
	}
	var rows strings.Builder
	for i := range 2000 {
		rows.WriteString(strings.Repeat("0", 60) + itoa(1000+i) + "\tapp:1\t/var/lib/x\t/srv/x\n")
	}
	id := strings.Repeat("f", 64)
	want := []string{id + "\tjc21/nginx-proxy-manager:2\t/data\t/srv/npm", id + "\tnginx:1\t/etc/nginx/nginx.conf\t/srv/n.conf", id + "\ttraefik:v3\t/dynamic\t/srv/d", id + "\ttraefik:v3\t/traefik.yml\t/srv/t.yml"}
	rows.WriteString(strings.Join(want, "\n") + "\n")
	cmd := exec.CommandContext(t.Context(), "sh", "-c", "LC_ALL=C; export LC_ALL\n"+part) //nolint:gosec // fixed shell
	cmd.Stdin = strings.NewReader(rows.String())
	out, err := cmd.Output()
	if got := strings.TrimSpace(string(out)); err != nil || got != strings.Join(want, "\n") {
		t.Errorf("%v\n%.800s", err, got)
	}
}
