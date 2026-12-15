package smb

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/hirochachacha/go-smb2/v2/x/protocol"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/files"
	"github.com/bifrost0x/webssh/internal/netpolicy"
)

func unitConfig(n Network, dial func(context.Context, string, string) (net.Conn, error)) Config {
	return Config{Network: n, AllowedTargets: []string{"nas.example", "127.0.0.1"}, ConnectTimeout: 500 * time.Millisecond,
		IOIdleTimeout: 500 * time.Millisecond, Dial: dial}
}

// Every refusal of the input happens before anything is admitted or
// dialled; an empty user name or an empty password is refused on its own.
func TestConnectRefusesInputBeforeDialling(t *testing.T) {
	n := &countingNetwork{}
	dialled := false
	cfg := unitConfig(n, func(context.Context, string, string) (net.Conn, error) { dialled = true; return nil, errTest })
	good := Target{Host: "nas.example", Share: "Data", Username: "alice", Password: []byte("pw")}
	for name, c := range map[string]struct {
		edit func(*Target)
		code fault.Code
	}{
		"empty user":         {func(t *Target) { t.Username = "" }, fault.InvalidRequest},
		"empty password":     {func(t *Target) { t.Password = nil }, fault.InvalidRequest},
		"empty both":         {func(t *Target) { t.Username, t.Password = "", nil }, fault.InvalidRequest},
		"user with domain":   {func(t *Target) { t.Username = `LAB\alice` }, fault.InvalidRequest},
		"control in user":    {func(t *Target) { t.Username = "a\tb" }, fault.InvalidRequest},
		"domain with at":     {func(t *Target) { t.Domain = "a@b" }, fault.InvalidRequest},
		"password too long":  {func(t *Target) { t.Password = []byte(strings.Repeat("p", MaxPassword+1)) }, fault.InvalidRequest},
		"password newline":   {func(t *Target) { t.Password = []byte("a\nb") }, fault.InvalidRequest},
		"admin share":        {func(t *Target) { t.Share = "ADMIN$" }, fault.InvalidRequest},
		"reserved share":     {func(t *Target) { t.Share = "con" }, fault.InvalidRequest},
		"host not allowed":   {func(t *Target) { t.Host = "evil.example" }, fault.SMBTargetNotAllowed},
		"host invalid":       {func(t *Target) { t.Host = "bad host" }, fault.SMBTargetNotAllowed},
		"host case and dots": {func(t *Target) { t.Host = "NAS.Example." }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			n.calls, dialled = 0, false
			tg := good
			tg.Password = []byte("pw")
			c.edit(&tg)
			_, err := Connect(t.Context(), cfg, tg)
			if c.code == "" {
				if n.calls != 1 || n.host != "nas.example" || n.port != DefaultPort || n.role != netpolicy.RoleSMB || !dialled {
					t.Fatalf("canonical host not admitted: %v %q %v", n.calls, n.host, err)
				}
				return
			}
			wantCode(t, err, c.code)
			if n.calls != 0 || dialled {
				t.Fatalf("refused input reached the network (admit %d, dial %v)", n.calls, dialled)
			}
		})
	}
}

func TestConnectClearsThePassword(t *testing.T) {
	pw := []byte("secret")
	_, _ = Connect(t.Context(), unitConfig(&countingNetwork{}, func(context.Context, string, string) (net.Conn, error) { return nil, errTest }),
		Target{Host: "nas.example", Share: "Data", Username: "alice", Password: pw})
	if string(pw) == "secret" {
		t.Fatal("password still in memory")
	}
}

type refusingNetwork struct{}

func (refusingNetwork) Admit(context.Context, netpolicy.Role, string, int) (netpolicy.Admitted, error) {
	return netpolicy.Admitted{}, fault.New(fault.TargetBlocked, "")
}

func TestConnectNetworkPolicyAndTimeouts(t *testing.T) {
	tg := Target{Host: "nas.example", Share: "Data", Username: "alice", Password: []byte("pw")}
	_, err := Connect(t.Context(), unitConfig(refusingNetwork{}, nil), tg)
	wantCode(t, err, fault.SMBTargetNotAllowed)
	if d := DiagnosticOf(err); d.Phase != PhaseTargetResolution {
		t.Errorf("diagnostic %+v", d)
	}

	// A server that accepts and never answers: the connect deadline ends
	// the negotiate.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	}()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	start := time.Now()
	tg.Password = []byte("pw")
	_, err = Connect(t.Context(), unitConfig(&countingNetwork{}, dial), tg)
	wantCode(t, err, fault.FileTimeout)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("timeout after %v", took)
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	tg.Password = []byte("pw")
	cfg := unitConfig(&countingNetwork{}, dial)
	cfg.ConnectTimeout = 5 * time.Second
	_, err = Connect(ctx, cfg, tg)
	wantCode(t, err, fault.SMBConnectCancelled)
	_, err = Connect(t.Context(), Config{}, tg)
	wantCode(t, err, fault.SMBConnectionFailed)
}

func TestErrorTextHasNoCause(t *testing.T) {
	err := classify(errors.New(`\\10.0.0.5\share\secret-name password=hunter2`), PhaseFileOperation)
	if s := err.Error(); strings.Contains(s, "hunter2") || strings.Contains(s, "secret-name") {
		t.Fatalf("cause in error text: %s", s)
	}
	fe, _ := fault.From(err)
	if fe.Message != "" || fe.Code != fault.OperationFailed {
		t.Fatalf("%+v", fe)
	}
}

func TestUnansweredDecidesOutcome(t *testing.T) {
	deadline, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"deadline":       {classifyCtx(deadline, errors.New("x"), PhaseFileOperation), true},
		"transport":      {fail(fault.SourceUnavailable, PhaseFileOperation, "TransportError", nil), true},
		"status":         {classify(&responseError, PhaseFileOperation), false},
		"status timeout": {func() error { e := classify(&ioTimeout, PhaseFileOperation); return e }(), false},
		"not applied":    {fail(fault.FileTimeout, PhaseFileOperation, causeNotApplied, nil), false},
		"invalid":        {fault.New(fault.InvalidRequest, ""), false},
	} {
		if got := unanswered(c.err); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	b := &Backend{}
	b.dead.Store(true) // taint must not reach a nil session in this unit test
	err := b.reconcile(classifyCtx(deadline, errors.New("x"), PhaseFileOperation), func() (bool, bool) { return true, true })
	if err != nil {
		t.Errorf("applied: %v", err)
	}
	err = b.reconcile(classifyCtx(deadline, errors.New("x"), PhaseFileOperation), func() (bool, bool) { return false, true })
	if fault.CodeOf(err) != fault.FileTimeout || unanswered(err) {
		t.Errorf("not applied: %v", err)
	}
	err = b.reconcile(classifyCtx(deadline, errors.New("x"), PhaseFileOperation), func() (bool, bool) { return false, false })
	wantCode(t, err, fault.OutcomeUnknown)
	if err := b.reconcile(classify(&responseError, PhaseFileOperation), func() (bool, bool) { t.Fatal("asked"); return false, false }); fault.CodeOf(err) != fault.FileConflict {
		t.Errorf("status passes: %v", err)
	}
}

// A server that answers NEGOTIATE with a status (an SMB 2 server without
// 3.1.1, for example) refused the negotiation, not the session setup.
func TestConnectNegotiateStatusHasTheTransportPhase(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var head [4]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		req := make([]byte, int(head[1])<<16|int(head[2])<<8|int(head[3]))
		if _, err := io.ReadFull(c, req); err != nil || len(req) < 64 {
			return
		}
		resp := make([]byte, 64+9)
		copy(resp, "\xfeSMB")
		binary.LittleEndian.PutUint16(resp[4:], 64)
		binary.LittleEndian.PutUint32(resp[8:], 0xC00000BB) // STATUS_NOT_SUPPORTED
		binary.LittleEndian.PutUint16(resp[14:], 1)         // credits granted
		binary.LittleEndian.PutUint32(resp[16:], 1)         // SMB2_FLAGS_SERVER_TO_REDIR
		copy(resp[24:32], req[24:32])                       // MessageId
		binary.LittleEndian.PutUint16(resp[64:], 9)         // ERROR response
		frame := append([]byte{0, 0, 0, byte(len(resp))}, resp...)
		_, _ = c.Write(frame)
		_, _ = io.Copy(io.Discard, c)
	}()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	tg := Target{Host: "nas.example", Share: "Data", Username: "alice", Password: []byte("pw")}
	_, err = Connect(t.Context(), unitConfig(&countingNetwork{}, dial), tg)
	if _, ok := errors.AsType[*protocol.ResponseError](err); !ok {
		t.Fatalf("not a status answer: %v", err)
	}
	if d := DiagnosticOf(err); d.Phase != PhaseTransportNegotiate {
		t.Errorf("status on NEGOTIATE: %+v", d)
	}
}

func TestPastFirstFrame(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want bool
	}{
		{"nothing", nil, false},
		{"split header", []byte{0, 0}, false},
		{"first frame", []byte{0, 0, 0, 2, 'a', 'b'}, false},
		{"second frame", []byte{0, 0, 0, 2, 'a', 'b', 0}, true},
	}
	for _, tt := range tests {
		server, client := net.Pipe()
		w := watch(client, time.Minute)
		go func() { _, _ = server.Write(tt.in); _ = server.Close() }()
		_, _ = io.Copy(io.Discard, iotest.OneByteReader(w))
		if got := w.pastFirstFrame(); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
}

// A server that stops reading ends a blocked write after the I/O idle
// timeout, not after the longer one of the library, and the operation
// reports a timeout.
func TestStalledWriteEndsAfterTheIdleTimeout(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	w := watch(client, 20*time.Millisecond)
	defer w.Close()
	if err := w.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, err := w.Write([]byte("x"))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stalled write: %v", err)
	}
	b := &Backend{}
	b.dead.Store(true)
	wantCode(t, b.fileError(t.Context(), &protocol.TransportError{Err: err}), fault.FileTimeout)
	wantCode(t, b.fileError(t.Context(), &protocol.TransportError{Err: io.EOF}), fault.SourceUnavailable)
}

func TestBackendRefusesAfterClose(t *testing.T) {
	b := &Backend{}
	b.dead.Store(true)
	ctx := t.Context()
	_, err := b.Stat(ctx, "/a", false)
	wantCode(t, err, fault.SourceUnavailable)
	_, err = b.Write(ctx, "/a", strings.NewReader(""), files.WriteOptions{})
	wantCode(t, err, fault.SourceUnavailable)
	wantCode(t, b.Mkdir(ctx, "/a"), fault.SourceUnavailable)
	wantCode(t, b.Rename(ctx, "/a", "/b"), fault.SourceUnavailable)
	wantCode(t, b.Remove(ctx, "/a", true, files.Budget{}), fault.SourceUnavailable)
	_, err = b.Home(ctx)
	wantCode(t, err, fault.SourceUnavailable)
	if c := b.Capabilities(); c.Ops.Has(files.CapChmod) || c.RootWritable || !c.CaseInsensitive {
		t.Errorf("capabilities %+v", c)
	}
}

// A failure before the server answers with an SMB status, opening TCP 445
// or negotiating, is the phase transport_negotiate of the diagnostics.
func TestConnectTransportFailuresHaveTheTransportPhase(t *testing.T) {
	tg := Target{Host: "nas.example", Share: "Data", Username: "alice", Password: []byte("pw")}
	_, err := Connect(t.Context(), unitConfig(&countingNetwork{}, func(context.Context, string, string) (net.Conn, error) {
		return nil, errTest
	}), tg)
	wantCode(t, err, fault.SMBConnectionFailed)
	if d := DiagnosticOf(err); d.Phase != PhaseTransportNegotiate {
		t.Errorf("refused connection: %+v", d)
	}

	// A server that closes the connection instead of answering NEGOTIATE.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	tg.Password = []byte("pw")
	_, err = Connect(t.Context(), unitConfig(&countingNetwork{}, dial), tg)
	wantCode(t, err, fault.SMBConnectionFailed)
	if d := DiagnosticOf(err); d.Phase != PhaseTransportNegotiate {
		t.Errorf("closed connection: %+v", d)
	}
}
