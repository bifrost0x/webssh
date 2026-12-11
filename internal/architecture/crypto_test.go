package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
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

// cryptoViolations reports production code that would weaken the
// post-quantum key exchange: an SSH client connection opened outside the
// handshake file, an algorithm list set outside internal/ssh/client, a TLS
// curve list (which replaces Go's default with X25519MLKEM768 first) and a
// debug switch (//go:debug) for the ML-KEM defaults.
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
				(x.Sel.Name == "NewClientConn" || x.Sel.Name == "Dial") && rel != sshHandshakeFile {
				problems = append(problems, rel+": opens an SSH client connection; only "+sshHandshakeFile+" does")
			}
			if x.Sel.Name == "CurvePreferences" {
				problems = append(problems, rel+": sets TLS CurvePreferences")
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
	for _, line := range strings.Split(string(readRepoFile(t, root, "go.mod")), "\n") {
		if strings.Contains(line, "mlkem") {
			t.Errorf("go.mod changes the ML-KEM defaults: %s", strings.TrimSpace(line))
		}
	}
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
