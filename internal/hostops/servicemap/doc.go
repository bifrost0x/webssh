// Package servicemap reads what runs on a server and how it is connected:
// domains, the web servers that serve them, the containers and programs
// they forward to and the volumes behind them.
//
// One fixed program (collect.sh) reads the host on a separate channel of
// the caller's terminal session. It writes nothing and changes nothing.
// The readers (docker.go, ports.go, nginx*.go, caddy*.go, traefik*.go) are
// pure functions from the text to facts, resolve.go finds the target of
// every route from the network of the web server that forwards it, and
// checks.go derives the findings.
//
// The rule of the package: a gap is reported, never guessed. A route gets
// a target only when exactly one fits. Everything read from the host is
// untrusted text, and the content of configuration files stays in this
// package: results carry names, ports, paths and positions, never lines.
package servicemap
