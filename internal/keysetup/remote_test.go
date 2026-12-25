package keysetup

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// localHost runs the programs with a shell of this machine.
type localHost struct {
	shell []string
	home  string
	done  chan struct{}
}

func (h localHost) ServerVersion() string { return "SSH-2.0-test" }
func (h localHost) Done() <-chan struct{} { return h.done }
func (h localHost) Exec(ctx context.Context, _ string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	program, err := io.ReadAll(stdin)
	if err != nil {
		return 0, err
	}
	args := append(h.shell[1:len(h.shell):len(h.shell)], "-c", string(program))
	c := exec.CommandContext(ctx, h.shell[0], args...)
	c.Env = []string{"PATH=" + os.Getenv("PATH")}
	if h.home != "" {
		c.Env = append(c.Env, "HOME="+h.home)
	}
	c.Stdout, c.Stderr = stdout, stderr
	_ = c.Run()
	return c.ProcessState.ExitCode(), nil
}

var testKey = Key{ID: "11111111-2222-4333-8444-555555555555", AuthorizedKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}

func shells(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for name, shell := range map[string][]string{"sh": {"sh"}, "bash": {"bash"}, "dash": {"dash"}, "busybox": {"busybox", "sh"}, "ksh": {"ksh"}} {
		if path, err := exec.LookPath(shell[0]); err == nil {
			out[name] = append([]string{path}, shell[1:]...)
		}
	}
	return out
}

func TestInstallAndRemove(t *testing.T) {
	const other = "ssh-rsa AAAAother other"
	added := line(testKey) + "\n"
	for shellName, shell := range shells(t) {
		for name, tc := range map[string]struct {
			before    string // authorized_keys; "-" for none
			setup     func(t *testing.T, home string)
			state     lineState
			openHome  bool
			installed string
			removed   string
		}{
			"no directory yet":        {before: "-", state: lineAdded, installed: added},
			"empty file":              {before: "", state: lineAdded, installed: added},
			"other keys":              {before: other + "\n", state: lineAdded, installed: other + "\n" + added, removed: other + "\n"},
			"no line end":             {before: other, state: lineAdded, installed: other + "\n" + added, removed: other + "\n"},
			"there already":           {before: testKey.AuthorizedKey + " me\n", state: linePresent, installed: testKey.AuthorizedKey + " me\n", removed: testKey.AuthorizedKey + " me\n"},
			"there as a comment only": {before: "# " + testKey.AuthorizedKey + "\n", state: lineAdded, installed: "# " + testKey.AuthorizedKey + "\n" + added, removed: "# " + testKey.AuthorizedKey + "\n"},
			"home open to others": {before: "-", state: lineAdded, openHome: true, installed: added,
				setup: func(t *testing.T, home string) { chmod(t, home, 0o775) }},
			"directory and file open to others": {before: other + "\n", state: lineAdded, installed: other + "\n" + added, removed: other + "\n",
				setup: func(t *testing.T, home string) {
					chmod(t, filepath.Join(home, ".ssh"), 0o777)
					chmod(t, filepath.Join(home, ".ssh", "authorized_keys"), 0o666)
				}},
			"link to a file elsewhere": {before: "-", state: lineAdded, installed: other + "\n" + added, removed: other + "\n",
				setup: func(t *testing.T, home string) {
					must(t, os.WriteFile(filepath.Join(home, "keys"), []byte(other+"\n"), 0o600))
					must(t, os.Mkdir(filepath.Join(home, ".ssh"), 0o700))
					must(t, os.Symlink("../keys", filepath.Join(home, ".ssh", "authorized_keys")))
				}},
			"not writable": {before: other + "\n", state: lineMissing, installed: other + "\n", removed: other + "\n",
				setup: func(t *testing.T, home string) {
					if os.Getuid() == 0 {
						t.Skip("root writes everywhere")
					}
					chmod(t, filepath.Join(home, ".ssh", "authorized_keys"), 0o400)
				}},
		} {
			t.Run(shellName+"/"+name, func(t *testing.T) {
				home := filepath.Join(t.TempDir(), "home of an account")
				must(t, os.Mkdir(home, 0o755))
				file := filepath.Join(home, ".ssh", "authorized_keys")
				if tc.before != "-" {
					must(t, os.Mkdir(filepath.Join(home, ".ssh"), 0o700))
					must(t, os.WriteFile(file, []byte(tc.before), 0o600))
				}
				if tc.setup != nil {
					tc.setup(t, home)
				}
				on := localHost{shell: shell, home: home, done: make(chan struct{})}
				state, openHome, err := install(t.Context(), on, testKey)
				if err != nil || state != tc.state || openHome != tc.openHome {
					t.Fatalf("install: %v %v %v", state, openHome, err)
				}
				read := func() string {
					b, err := os.ReadFile(file)
					must(t, err)
					return string(b)
				}
				if got := read(); got != tc.installed {
					t.Errorf("installed %q, want %q", got, tc.installed)
				}
				if state == lineAdded {
					for _, path := range []string{file, filepath.Dir(file)} {
						if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o022 != 0 {
							t.Errorf("%s: %v %v", path, info.Mode(), err)
						}
					}
					if state, _, err := install(t.Context(), on, testKey); err != nil || state != linePresent {
						t.Errorf("a second time: %v %v", state, err)
					}
				}
				if err := remove(t.Context(), on, testKey); err != nil {
					t.Fatalf("remove: %v", err)
				}
				if got := read(); got != tc.removed {
					t.Errorf("removed %q, want %q", got, tc.removed)
				}
				if rest, _ := filepath.Glob(filepath.Join(home, ".ssh", "*.webssh.*")); len(rest) != 0 {
					t.Errorf("left %v", rest)
				}
			})
		}
	}
}

func TestInstallWithoutAShellOrHome(t *testing.T) {
	for name, on := range map[string]localHost{
		"no home":  {shell: []string{"sh"}},
		"no shell": {shell: []string{"echo", "This account is currently not available."}, home: t.TempDir()},
	} {
		if state, _, err := install(t.Context(), on, testKey); err != nil || state != lineMissing {
			t.Errorf("%s: %v %v", name, state, err)
		}
	}
	bad := testKey
	bad.AuthorizedKey = "ssh-ed25519 AAAA'; id; '"
	if _, err := runProgram(t.Context(), localHost{shell: []string{"sh"}, home: t.TempDir()}, bad, installProgram); err == nil {
		t.Error("a value that is not inert reached the program")
	}
}

func chmod(t *testing.T, path string, mode os.FileMode) { t.Helper(); must(t, os.Chmod(path, mode)) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestLineNamesTheKey(t *testing.T) {
	if got := line(testKey); !strings.HasSuffix(got, " webssh-"+testKey.ID) {
		t.Errorf("line %q", got)
	}
}
