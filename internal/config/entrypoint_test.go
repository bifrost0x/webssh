package config

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bifrost0x/webssh/internal/oracletest"
)

// entryCase prepares a directory tree under root and names the
// environment for the startup rules of entrypoint.sh.
type entryCase struct {
	name  string
	setup func(t *testing.T, root string)
	env   func(root string) map[string]string
	// want, when not nil, is the expected outcome; "<generated>" stands
	// for a new 64-digit hex secret.
	want *entryResult
}

type entryResult struct {
	failed            bool
	dataDir, secret   string
	source            SecretSource
	dataDirFromRootFn func(root string) string
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func dataEnv(sub string, extra ...string) func(root string) map[string]string {
	return func(root string) map[string]string {
		env := map[string]string{"DATA_DIR": root + "/" + sub}
		for i := 0; i+1 < len(extra); i += 2 {
			env[extra[i]] = extra[i+1]
		}
		return env
	}
}

func ok(sub, secret string, source SecretSource) *entryResult {
	return &entryResult{secret: secret, source: source, dataDirFromRootFn: func(root string) string { return filepath.Join(root, sub) }}
}

var failed = &entryResult{failed: true}

func entryCases() []entryCase {
	file := func(content string) func(t *testing.T, root string) {
		return func(t *testing.T, root string) { writeFile(t, filepath.Join(root, "d", "secret_key"), content, 0o600) }
	}
	return []entryCase{
		{name: "environment wins", env: dataEnv("d", "SECRET_KEY", " my secret "), setup: file("other\n"), want: ok("d", " my secret ", SecretFromEnvironment)},
		{name: "placeholder uses file", env: dataEnv("d", "SECRET_KEY", "changeme"), setup: file("from-file\n"), want: ok("d", "from-file", SecretFromFile)},
		{name: "placeholder with spaces and case", env: dataEnv("d", "SECRET_KEY", " Change\tMe "), setup: file("from-file\n"), want: ok("d", "from-file", SecretFromFile)},
		{name: "template placeholder", env: dataEnv("d", "SECRET_KEY", "<YOUR-SECRET-KEY>"), setup: file("f\n"), want: ok("d", "f", SecretFromFile)},
		{name: "non-breaking space is not removed", env: dataEnv("d", "SECRET_KEY", " changeme"), setup: file("f\n"), want: ok("d", " changeme", SecretFromEnvironment)},
		{name: "CRLF keeps CR", env: dataEnv("d"), setup: file("key\r\n"), want: ok("d", "key\r", SecretFromFile)},
		{name: "all trailing LF removed", env: dataEnv("d"), setup: file("key\n\n\n"), want: ok("d", "key", SecretFromFile)},
		{name: "inner LF kept", env: dataEnv("d"), setup: file("a\nb\n"), want: ok("d", "a\nb", SecretFromFile)},
		{name: "NUL bytes dropped", env: dataEnv("d"), setup: file("ab\x00cd\n"), want: ok("d", "abcd", SecretFromFile)},
		{name: "empty file exports empty secret", env: dataEnv("d"), setup: file(""), want: ok("d", "", SecretFromFile)},
		{name: "generated", env: dataEnv("d"), want: ok("d", "<generated>", SecretFromFile)},
		{name: "generated in new directory", env: dataEnv("new/deeper"), want: ok("new/deeper", "<generated>", SecretFromFile)},
		{name: "relative data dir", env: func(string) map[string]string { return map[string]string{"DATA_DIR": "data"} }, want: failed},
		{name: "trailing slash and dots", env: dataEnv("x/./y/../d/"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "x", "d", "secret_key"), "k\n", 0o600)
		}, want: ok("x/d", "k", SecretFromFile)},
		{name: "double slashes", env: dataEnv("/d//"), setup: file("k\n"), want: ok("d", "k", SecretFromFile)},
		{name: "symlinked data dir", env: dataEnv("link"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "real", "secret_key"), "k\n", 0o600)
			symlink(t, filepath.Join(root, "real"), filepath.Join(root, "link"))
		}, want: ok("real", "k", SecretFromFile)},
		{name: "relative symlink", env: dataEnv("link"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "real", "secret_key"), "k\n", 0o600)
			symlink(t, "real", filepath.Join(root, "link"))
		}, want: ok("real", "k", SecretFromFile)},
		{name: "dangling symlink is created", env: dataEnv("link"), setup: func(t *testing.T, root string) {
			symlink(t, filepath.Join(root, "target"), filepath.Join(root, "link"))
		}, want: ok("target", "<generated>", SecretFromFile)},
		{name: "symlink loop", env: dataEnv("a/data"), setup: func(t *testing.T, root string) {
			symlink(t, filepath.Join(root, "b"), filepath.Join(root, "a"))
			symlink(t, filepath.Join(root, "a"), filepath.Join(root, "b"))
		}, want: failed},
		{name: "trailing newline in name", env: func(root string) map[string]string {
			return map[string]string{"DATA_DIR": filepath.Join(root, "nl") + "\n"}
		}, want: ok("nl", "<generated>", SecretFromFile)},
		{name: "secret file is a directory", env: dataEnv("d"), setup: func(t *testing.T, root string) {
			if err := os.MkdirAll(filepath.Join(root, "d", "secret_key"), 0o700); err != nil {
				t.Fatal(err)
			}
		}, want: failed},
		{name: "secret file is a symlink", env: dataEnv("d"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "elsewhere"), "linked\n", 0o600)
			if err := os.MkdirAll(filepath.Join(root, "d"), 0o700); err != nil {
				t.Fatal(err)
			}
			symlink(t, filepath.Join(root, "elsewhere"), filepath.Join(root, "d", "secret_key"))
		}, want: ok("d", "linked", SecretFromFile)},
		{name: "unreadable secret file", env: dataEnv("d"), setup: func(t *testing.T, root string) {
			if os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			writeFile(t, filepath.Join(root, "d", "secret_key"), "k\n", 0o000)
		}, want: failed},
		{name: "legacy secret without new file", env: dataEnv("d"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "legacy", "secret_key"), "old\n", 0o600)
		}, want: failed},
		{name: "legacy secret differs", env: dataEnv("d"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "legacy", "secret_key"), "old\n", 0o600)
			writeFile(t, filepath.Join(root, "d", "secret_key"), "old", 0o600)
		}, want: failed},
		{name: "legacy secret equal", env: dataEnv("d"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "legacy", "secret_key"), "same\n", 0o600)
			writeFile(t, filepath.Join(root, "d", "secret_key"), "same\n", 0o600)
		}, want: ok("d", "same", SecretFromFile)},
		{name: "legacy ignored with environment secret", env: dataEnv("d", "SECRET_KEY", "explicit-secret"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "legacy", "secret_key"), "old\n", 0o600)
		}, want: ok("d", "explicit-secret", SecretFromEnvironment)},
		{name: "legacy is the data dir", env: dataEnv("legacy"), setup: func(t *testing.T, root string) {
			writeFile(t, filepath.Join(root, "legacy", "secret_key"), "same\n", 0o600)
		}, want: ok("legacy", "same", SecretFromFile)},
	}
}

var hexSecret = regexp.MustCompile(`^[0-9a-f]{64}$`)

// prepareLikeEntrypoint creates the directories entrypoint.sh creates;
// internal/platform does this in the Go release.
func prepareLikeEntrypoint(dataDir string) error {
	for _, d := range []string{dataDir, filepath.Join(dataDir, "logs"), filepath.Join(dataDir, "keys")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func runGoEntrypoint(root string, env map[string]string) (entryResult, error) {
	lookup := lookupMap(env)
	dataDir, err := resolveDataDir(osFS{}, lookup)
	if err != nil {
		return entryResult{}, err
	}
	if err := prepareLikeEntrypoint(dataDir); err != nil {
		return entryResult{}, err
	}
	res, _, err := resolveSecretKey(osFS{}, createSecretFile, filepath.Join(root, "legacy", "secret_key"), dataDir, lookup)
	if err != nil {
		return entryResult{}, err
	}
	return entryResult{dataDir: dataDir, secret: string(res.Key.value), source: res.Source}, nil
}

func checkEntry(t *testing.T, root string, want entryResult, got entryResult, err error) {
	t.Helper()
	if want.failed {
		if err == nil {
			t.Fatalf("started with %+v, want a failure", got)
		}
		return
	}
	if err != nil {
		t.Fatalf("failed: %v", err)
	}
	if wantDir := want.dataDirFromRootFn(root); got.dataDir != wantDir {
		t.Errorf("DATA_DIR %q, want %q", got.dataDir, wantDir)
	}
	if got.source != want.source {
		t.Errorf("source %q, want %q", got.source, want.source)
	}
	if want.secret == "<generated>" {
		if !hexSecret.MatchString(got.secret) {
			t.Errorf("generated secret %q is not 64 hex digits", got.secret)
		}
		data, err := os.ReadFile(filepath.Join(got.dataDir, "secret_key"))
		if err != nil || string(data) != got.secret+"\n" {
			t.Errorf("secret file %q, %v; want the secret and a line feed", data, err)
		}
		if info, err := os.Stat(filepath.Join(got.dataDir, "secret_key")); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("secret file: %v, %v; want mode 0600", info, err)
		}
	} else if got.secret != want.secret {
		t.Errorf("secret %q, want %q", got.secret, want.secret)
	}
}

// TestEntrypointRules pins the DATA_DIR and SECRET_KEY rules of
// entrypoint.sh (entity A02).
func TestEntrypointRules(t *testing.T) {
	for _, tc := range entryCases() {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.setup != nil {
				tc.setup(t, root)
			}
			got, err := runGoEntrypoint(root, tc.env(root))
			checkEntry(t, root, *tc.want, got, err)
		})
	}
}

// entryAnswer is the outcome of the Python release's entrypoint.sh for one
// case: the case's root reads $ROOT and a secret it generated (64 hex
// digits, written with a line feed to DATA_DIR/secret_key, mode 0600)
// reads <generated>.
type entryAnswer struct {
	Failed  bool   `json:"failed"`
	DataDir string `json:"data_dir,omitempty"`
	Secret  string `json:"secret,omitempty"`
	Source  string `json:"source,omitempty"`
}

// entryRequest describes a case as entrypoint.sh sees it: the tree under
// root after the setup and the environment, root written as $ROOT.
func entryRequest(t *testing.T, tc entryCase) map[string]any {
	t.Helper()
	root := t.TempDir()
	if tc.setup != nil {
		tc.setup(t, root)
	}
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			tree[rel] = "link " + strings.ReplaceAll(target, root, "$ROOT")
		case info.IsDir():
			tree[rel] = "dir " + info.Mode().Perm().String()
		default:
			data, err := os.ReadFile(path) // #nosec G304 -- test tree
			if err != nil && info.Mode().Perm()&0o400 == 0 {
				data = nil // unreadable on purpose
			} else if err != nil {
				return err
			}
			tree[rel] = "file " + info.Mode().Perm().String() + " " + strconv.Quote(string(data))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for k, v := range tc.env(root) {
		env[k] = strings.ReplaceAll(v, root, "$ROOT")
	}
	return map[string]any{"tree": tree, "env": env}
}

// TestEntrypointDifferential compares the table of entryCases, which
// TestEntrypointRules holds Go to, with the real entrypoint.sh of the
// Python release on the same trees, as recorded in
// testdata/python_entrypoint.json.
func TestEntrypointDifferential(t *testing.T) {
	rec := oracletest.Open(t, "testdata/python_entrypoint.json")
	for _, tc := range entryCases() {
		t.Run(tc.name, func(t *testing.T) {
			py := oracletest.Answer[entryAnswer](t, rec, tc.name, entryRequest(t, tc))
			if py.Failed != tc.want.failed {
				t.Fatalf("Python failed=%v, table says %v", py.Failed, tc.want.failed)
			}
			if py.Failed {
				return
			}
			if want := tc.want.dataDirFromRootFn("$ROOT"); py.DataDir != want {
				t.Errorf("DATA_DIR %q, table %q", py.DataDir, want)
			}
			if py.Source != string(tc.want.source) || py.Secret != tc.want.secret {
				t.Errorf("secret %q from %q, table %q from %q", py.Secret, py.Source, tc.want.secret, tc.want.source)
			}
		})
	}
}

// A SECRET_KEY that differs from DATA_DIR/secret_key wins, as in
// entrypoint.sh, but the start warns: the file takes over as soon as the
// variable is removed, and a file left by a start without the right key
// does not belong to the data.
func TestSecretFromEnvironmentWarnsAboutADifferentFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "secret_key"), "file-secret\n", 0o600)
	legacy := filepath.Join(t.TempDir(), "secret_key")
	conflict := func(warns []Warning) bool {
		for _, w := range warns {
			if w.Kind == WarnSecret && strings.Contains(w.Message, "differs from SECRET_KEY") {
				return true
			}
		}
		return false
	}
	res, warns, err := resolveSecretKey(osFS{}, createSecretFile, legacy, dir, lookupMap(map[string]string{"SECRET_KEY": "env-secret"}))
	if err != nil || res.Source != SecretFromEnvironment || !conflict(warns) {
		t.Fatalf("source %q, warnings %v, err %v; want the environment and a conflict warning", res.Source, warns, err)
	}
	for _, w := range warns {
		if strings.Contains(w.Message, "env-secret") || strings.Contains(w.Message, "file-secret") {
			t.Fatalf("warning reveals a secret: %q", w.Message)
		}
	}
	_, warns, _ = resolveSecretKey(osFS{}, createSecretFile, legacy, dir, lookupMap(map[string]string{"SECRET_KEY": "file-secret"}))
	if conflict(warns) {
		t.Fatalf("same secret warned: %v", warns)
	}
}

// SECRET_KEY_FILE names a secret outside the data directory. It takes the
// place of SECRET_KEY; nothing is generated or written when it is wrong.
func TestSecretFromAnExternalFile(t *testing.T) {
	secrets, dir := t.TempDir(), t.TempDir()
	path := filepath.Join(secrets, "webssh_secret_key")
	writeFile(t, path, "external-secret-external-secret-0123\n", 0o400)
	// Kubernetes mounts secrets as links.
	link := filepath.Join(secrets, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(t.TempDir(), "secret_key")
	created := func(string, []byte) error {
		t.Error("a secret file was created")
		return nil
	}
	for _, name := range []string{path, link} {
		lookup := lookupMap(map[string]string{"SECRET_KEY_FILE": name, "SECRET_KEY": "Change Me"})
		res, _, err := resolveSecretKey(osFS{}, created, legacy, dir, lookup)
		if err != nil || res.Source != SecretFromEnvironment || string(res.Key.Bytes()) != "external-secret-external-secret-0123" {
			t.Fatalf("%s: source %q, err %v", name, res.Source, err)
		}
		// The configuration reads the secret like a SECRET_KEY that was set.
		if got, ok := res.Overlay(dir, lookup)("SECRET_KEY"); !ok || got != "external-secret-external-secret-0123" {
			t.Fatalf("%s: SECRET_KEY for the configuration is %q", name, got)
		}
	}

	empty := filepath.Join(secrets, "empty")
	writeFile(t, empty, "\n", 0o400)
	large := filepath.Join(secrets, "large")
	writeFile(t, large, strings.Repeat("k", maxExportedSecret+1), 0o400)
	for name, env := range map[string]map[string]string{
		"relative path":   {"SECRET_KEY_FILE": "secrets/key"},
		"missing file":    {"SECRET_KEY_FILE": filepath.Join(secrets, "none")},
		"a directory":     {"SECRET_KEY_FILE": secrets},
		"an empty file":   {"SECRET_KEY_FILE": empty},
		"too large":       {"SECRET_KEY_FILE": large},
		"dangling link":   {"SECRET_KEY_FILE": filepath.Join(secrets, "dangling")},
		"no secret in it": {"SECRET_KEY_FILE": empty, "SECRET_KEY": ""},
	} {
		_, _, err := resolveSecretKey(osFS{}, created, legacy, dir, lookupMap(env))
		if cfgErr, ok := errors.AsType[*Error](err); !ok || cfgErr.Variable != "SECRET_KEY_FILE" {
			t.Errorf("%s: err %v, want a SECRET_KEY_FILE error", name, err)
		} else if strings.Contains(err.Error(), "external-secret") {
			t.Errorf("%s: the error reveals a secret: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "secret_key")); !os.IsNotExist(err) {
		t.Fatalf("DATA_DIR/secret_key after the failed starts: %v", err)
	}
}

// Up to 3.6.4 SECRET_KEY_FILE was ignored. An installation that has set it
// all the same keeps the secret its data depends on, whatever the file is.
func TestExternalSecretLeavesTheSecretInUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "webssh_secret_key")
	writeFile(t, path, "external-secret-external-secret-0123\n", 0o400)
	refuse := func(string, []byte) error { return errors.New("a secret file was created") }
	for _, external := range []string{path, "relative", path + "-missing"} {
		dir := t.TempDir()
		legacy := filepath.Join(t.TempDir(), "secret_key")
		check := func(env, want string, source SecretSource) {
			t.Helper()
			res, warns, err := resolveSecretKey(osFS{}, refuse, legacy, dir, lookupMap(map[string]string{"SECRET_KEY_FILE": external, "SECRET_KEY": env}))
			if err != nil || res.Source != source || string(res.Key.Bytes()) != want {
				t.Fatalf("SECRET_KEY_FILE %q: source %q, err %v", external, res.Source, err)
			}
			if !slices.ContainsFunc(warns, func(w Warning) bool {
				return w.Variable == "SECRET_KEY_FILE" && !strings.Contains(w.Message, want) &&
					strings.Contains(w.Message, "is the wrong one") == (external == path && source == SecretFromFile)
			}) {
				t.Fatalf("SECRET_KEY_FILE %q: no warning about the unused setting in %v", external, warns)
			}
		}
		check("secret-of-the-environment", "secret-of-the-environment", SecretFromEnvironment)
		writeFile(t, filepath.Join(dir, "secret_key"), "secret-of-the-data-directory\n", 0o600)
		check("", "secret-of-the-data-directory", SecretFromFile)
	}
}
