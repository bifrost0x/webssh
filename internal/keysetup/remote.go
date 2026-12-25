package keysetup

import (
	"bytes"
	"context"
	_ "embed"
	"strings"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// The programs are fixed text of this package and run in sh whatever the
// login shell is. The only values in them are the public key and the
// comment WebSSH gives it, checked to be inert.
var (
	//go:embed remote/common.sh
	commonProgram string
	//go:embed remote/install.sh
	installProgram string
	//go:embed remote/remove.sh
	removeProgram string
)

// answer starts the one line a program prints; a login shell may print
// text of its own before it.
const answer = "webssh-key "

const checkProgram = "printf 'webssh-key ok\\n'\n"

// lineState says what an install found and did.
type lineState int

const (
	lineMissing lineState = iota // the host has no such line: no shell, or not writable
	linePresent                  // it was there already
	lineAdded                    // this run added it, or may have
)

// remoteHost is the connection the programs run on (*client.Conn).
type remoteHost interface {
	remotecmd.Executor
	ServerVersion() string
	Done() <-chan struct{}
}

// line is the authorized_keys line of a key. The comment names the stored
// key, so the line can be found and removed later.
func line(k Key) string { return k.AuthorizedKey + " webssh-" + k.ID }

// install adds the line of k to the account's authorized_keys. A host
// where that is not possible is lineMissing without an error; openHome
// reports a home directory others may write to.
func install(ctx context.Context, on remoteHost, k Key) (state lineState, openHome bool, err error) {
	fields, err := runProgram(ctx, on, k, installProgram)
	switch {
	case ctx.Err() != nil || closed(on):
		// It is not known how far the program got.
		return lineAdded, false, fault.Wrap(fault.Unreachable, err, "")
	case err != nil:
		return lineMissing, false, nil
	}
	if len(fields) == 2 && fields[0] == "added" {
		return lineAdded, fields[1] == "yes", nil
	}
	if len(fields) == 2 && fields[0] == "present" {
		return linePresent, fields[1] == "yes", nil
	}
	return lineMissing, false, nil
}

// remove takes the line of k out again.
func remove(ctx context.Context, on remoteHost, k Key) error {
	fields, err := runProgram(ctx, on, k, removeProgram)
	if err != nil {
		return err
	}
	if len(fields) != 1 || fields[0] != "removed" {
		return fault.New(fault.NotAvailable, "")
	}
	return nil
}

// answers reports a sign-in that may run commands.
func answers(ctx context.Context, on remotecmd.Executor) error {
	c, err := remotecmd.Program(checkProgram)
	if err != nil {
		return err
	}
	r, err := remotecmd.Run(ctx, on, c)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !bytes.Contains(r.Stdout, []byte(answer+"ok\n")) {
		return errRejected
	}
	return nil
}

func runProgram(ctx context.Context, on remoteHost, k Key, program string) ([]string, error) {
	keyType, blob, _ := strings.Cut(k.AuthorizedKey, " ")
	if !remotecmd.Inert(keyType) || !remotecmd.Inert(blob) || !remotecmd.Inert(k.ID) {
		return nil, fault.New(fault.InvalidValue, "")
	}
	server := "other"
	if strings.Contains(strings.ToLower(on.ServerVersion()), "dropbear") {
		server = "dropbear"
	}
	c, err := remotecmd.Program("server=" + server + "\nblob='" + blob + "'\nline='" + line(k) + "'\n" + commonProgram + program)
	if err != nil {
		return nil, err
	}
	r, err := remotecmd.Run(ctx, on, c)
	if err != nil {
		return nil, err
	}
	for l := range strings.Lines(string(r.Stdout)) {
		if rest, ok := strings.CutPrefix(l, answer); ok {
			return strings.Fields(rest), nil
		}
	}
	return nil, nil
}

func closed(on remoteHost) bool {
	select {
	case <-on.Done():
		return true
	default:
		return false
	}
}
