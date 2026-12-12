package architecture

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// sshModule is the SSH library; sshHandshakeFile is the one file that opens
// SSH client connections, so every connection gets the algorithm lists of
// internal/ssh/client, the hybrid post-quantum key exchange first.
const (
	sshModule        = "golang.org/x/crypto/ssh"
	sshHandshakeFile = "internal/ssh/client/handshake.go"
	sshClientDir     = "internal/ssh/client/"
)

// sshClientEntryPoints are the x/crypto/ssh functions that run a client
// handshake.
var sshClientEntryPoints = []string{"Dial", "NewClientConn", "NewControlClientConn"}

// cryptoViolations reports production code that would weaken the
// post-quantum key exchange: an SSH client connection opened outside the
// handshake file, an SSH key exchange list set outside internal/ssh/client
// (in a composite literal or by assignment), a TLS curve list (which
// replaces Go's default with X25519MLKEM768 first) and a debug switch
// (//go:debug) for the ML-KEM defaults.
func cryptoViolations(rel string, src []byte) ([]string, error) {
	if strings.HasSuffix(rel, "_test.go") {
		return nil, nil
	}
	f, err := parser.ParseFile(token.NewFileSet(), rel, src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var problems []string
	for _, g := range f.Comments {
		for _, c := range g.List {
			if strings.HasPrefix(c.Text, "//go:debug") && strings.Contains(c.Text, "mlkem") {
				problems = append(problems, rel+": go:debug changes the ML-KEM defaults")
			}
		}
	}
	sshName := ""
	for _, spec := range f.Imports {
		if p, err := strconv.Unquote(spec.Path.Value); err == nil && p == sshModule {
			sshName = "ssh"
			if spec.Name != nil {
				sshName = spec.Name.Name
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && sshName != "" && id.Name == sshName &&
				slices.Contains(sshClientEntryPoints, x.Sel.Name) && rel != sshHandshakeFile {
				problems = append(problems, rel+": opens an SSH client connection; only "+sshHandshakeFile+" does")
			}
			if x.Sel.Name == "CurvePreferences" {
				problems = append(problems, rel+": sets TLS CurvePreferences")
			}
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "KeyExchanges" && !strings.HasPrefix(rel, sshClientDir) {
					problems = append(problems, rel+": sets SSH key exchanges outside "+sshClientDir)
				}
			}
		case *ast.KeyValueExpr:
			id, ok := x.Key.(*ast.Ident)
			if !ok {
				break
			}
			if id.Name == "CurvePreferences" {
				problems = append(problems, rel+": sets TLS CurvePreferences")
			}
			if id.Name == "KeyExchanges" && sshName != "" && !strings.HasPrefix(rel, sshClientDir) {
				problems = append(problems, rel+": sets SSH key exchanges outside "+sshClientDir)
			}
		}
		return true
	})
	return problems, nil
}

func TestPostQuantumKeyExchangeNotWeakened(t *testing.T) {
	root := moduleRoot(t)
	found := walkRepo(t, root)
	for _, rel := range found.goFiles {
		problems, err := cryptoViolations(rel, readRepoFile(t, root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			t.Error(p)
		}
	}
	for line := range strings.SplitSeq(string(readRepoFile(t, root, "go.mod")), "\n") {
		if strings.Contains(line, "mlkem") {
			t.Errorf("go.mod changes the ML-KEM defaults: %s", strings.TrimSpace(line))
		}
	}
	// GODEBUG=tlsmlkem=0 turns the TLS hybrid off; no Dockerfile, compose
	// file, CI workflow, template or document may set or suggest it.
	for _, rel := range sourceFiles(t, root) {
		if strings.HasPrefix(rel, "internal/architecture/") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(bytes.ToLower(raw), []byte("tlsmlkem")) {
			t.Errorf("%s: mentions the tlsmlkem switch", rel)
		}
	}
}

// sourceFiles lists the regular files of the checkout that git tracks or
// would track: build output and other ignored files are left out, because
// every Go binary names the tlsmlkem setting of its runtime. Without git
// (an unpacked source archive) every file outside .git, node_modules and
// vendor is listed.
func sourceFiles(t *testing.T, root string) []string {
	t.Helper()
	cmd := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "-z")
	cmd.Dir = root
	if out, err := cmd.Output(); err == nil {
		var files []string
		for rel := range strings.SplitSeq(strings.TrimSuffix(string(out), "\x00"), "\x00") {
			info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
			if rel != "" && err == nil && info.Mode().IsRegular() {
				files = append(files, rel)
			}
		}
		return files
	}
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
			return filepath.SkipDir
		}
		if d.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestCryptoViolations(t *testing.T) {
	cases := []struct {
		name, file, src string
		want            int
	}{
		{"handshake file", sshHandshakeFile, `package client
import "golang.org/x/crypto/ssh"
var f = ssh.NewClientConn`, 0},
		{"second dial path", "internal/automation/connect.go", `package automation
import xssh "golang.org/x/crypto/ssh"
func f() { xssh.Dial("tcp", "h:22", nil) }`, 1},
		{"own algorithm list", "internal/hosts/probe.go", `package hosts
import "golang.org/x/crypto/ssh"
var c = ssh.ClientConfig{Config: ssh.Config{KeyExchanges: []string{"curve25519-sha256"}}}`, 1},
		{"algorithm list in the client", "internal/ssh/client/algorithms.go", `package client
import "golang.org/x/crypto/ssh"
var a = ssh.Algorithms{KeyExchanges: nil}`, 0},
		{"tls curves", "internal/auth/oidc/http_client.go", `package oidc
import "crypto/tls"
var c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}`, 1},
		{"go:debug", "cmd/webssh/main.go", "//go:debug tlsmlkem=0\npackage main", 1},
		{"key exchanges assigned", "internal/automation/run.go", `package automation
import "golang.org/x/crypto/ssh"
func f(c *ssh.ClientConfig) { c.KeyExchanges = []string{"curve25519-sha256"} }`, 1},
		{"key exchanges assigned without the import", "internal/automation/run.go", `package automation
func f(c *config) { c.KeyExchanges = nil }`, 1},
		{"control connection", "internal/automation/control.go", `package automation
import "golang.org/x/crypto/ssh"
var f = ssh.NewControlClientConn`, 1},
		{"test files are free", "internal/ssh/client/x_test.go", `package client
import "golang.org/x/crypto/ssh"
var f = ssh.Dial`, 0},
	}
	for _, tt := range cases {
		got, err := cryptoViolations(tt.file, []byte(tt.src))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != tt.want {
			t.Errorf("%s: %d problems %v, want %d", tt.name, len(got), got, tt.want)
		}
	}
}
