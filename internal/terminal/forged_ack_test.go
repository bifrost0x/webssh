package terminal_test

import (
	"context"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/bifrost0x/webssh/internal/quota"
	"github.com/bifrost0x/webssh/internal/realtime"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/client"
	"github.com/bifrost0x/webssh/internal/terminal"
)

// floodShell produces output as fast as it is read and counts it.
type floodShell struct {
	produced *atomic.Int64
	once     sync.Once
	gone     chan struct{}
}

func (s *floodShell) Read(p []byte) (int, error) {
	select {
	case <-s.gone:
		return 0, context.Canceled
	default:
	}
	for i := range p {
		p[i] = 'A'
	}
	s.produced.Add(int64(len(p)))
	return len(p), nil
}
func (s *floodShell) Write(p []byte) (int, error) { return len(p), nil }
func (s *floodShell) Resize(int, int) error       { return nil }
func (s *floodShell) Wait() error                 { <-s.gone; return nil }
func (s *floodShell) Close() error                { s.once.Do(func() { close(s.gone) }); return nil }

type floodShells struct{ produced atomic.Int64 }

func (f *floodShells) OpenShell(context.Context, client.Target, client.Interaction, int, int) (client.Shell, error) {
	return &floodShell{produced: &f.produced, gone: make(chan struct{})}, nil
}

func floodRig(t *testing.T, rtCfg realtime.Config) (*httptest.Server, *floodShells, *terminal.Manager) {
	t.Helper()
	return floodRigWith(t, terminal.Config{}, rtCfg)
}

func floodRigWith(t *testing.T, cfg terminal.Config, rtCfg realtime.Config) (*httptest.Server, *floodShells, *terminal.Manager) {
	t.Helper()
	limits := maps.Clone(quota.DefaultLimits)
	limits[quota.SSHSession] = quota.Limit{Global: 10, PerUser: 5}
	quotas, err := quota.New(limits)
	if err != nil {
		t.Fatal(err)
	}
	shells := &floodShells{}
	sess := &sessions{revoked: map[string]bool{}}
	log := slog.New(slog.DiscardHandler)
	m, err := terminal.New(cfg, terminal.Deps{Shells: shells, Log: log, Quotas: quotas})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := realtime.NewServer(rtCfg,
		realtime.Deps{Origin: &realtime.OriginPolicy{}, Sessions: sess, Revocations: &sess.feed, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	srv.Mount(m.Routes()...)
	srv.HandleBinary(m.HandleBinary)
	srv.SetRestorer(m)
	srv.OnClose(m.PeerClosed)
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		ts.Close()
		_ = m.Shutdown(ctx)
	})
	return ts, shells, m
}

// openFlood dials, opens a terminal on channel 1 and returns once the open
// result arrived. Output frames read on the way are not acknowledged.
func openFlood(t *testing.T, ts *httptest.Server) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h := http.Header{"Origin": {ts.URL}, "Cookie": {"session=tok-1-s1"}}
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), &websocket.DialOptions{
		HTTPHeader: h, Subprotocols: []string{protocol.Subprotocol(protocol.Version)}})
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadLimit(1 << 20)
	t.Cleanup(func() { _ = ws.CloseNow() })
	b, err := protocol.EncodeEnvelope(protocol.TypeTerminalOpen, "q1",
		protocol.TerminalOpen{Ch: 1, RequestID: "r1", Target: openTarget()})
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Write(ctx, websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if typ != websocket.MessageText {
			continue
		}
		env, err := protocol.DecodeEnvelope(data)
		if err != nil {
			t.Fatal(err)
		}
		if env.T == protocol.TypeResult && env.ID == "q1" {
			return ws
		}
	}
}

// readWhileAttached waits d and returns how much the shell produced, failing
// if the stream was detached before: a detached session reads its shell
// without credit, which would hide what the attachment let through.
func readWhileAttached(t *testing.T, m *terminal.Manager, shells *floodShells, d time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if m.Stats().Attachments == 0 {
			t.Fatal("the stream was detached during the measurement")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return shells.produced.Load()
}

// An acknowledgement only releases credit for frames that were written to
// the socket. A client that stops reading and acknowledges every sequence
// in advance gets no more output than the output window plus what the
// socket buffers hold; the outbound queue does not fill up.
func TestForgedAcksDoNotBypassOutputWindow(t *testing.T) {
	ts, shells, m := floodRig(t, realtime.Config{QueueBytes: 256 << 20, QueueLen: 1 << 16})
	ws := openFlood(t, ts)

	stop := make(chan struct{})
	done := make(chan struct{})
	defer func() { close(stop); <-done }()
	go func() {
		defer close(done)
		ack := protocol.AppendFrame(nil, protocol.Frame{Kind: protocol.KindAck, Channel: 1, Seq: math.MaxUint64})
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			if ws.Write(context.Background(), websocket.MessageBinary, ack) != nil {
				return
			}
		}
	}()

	// The window per connection is 512 KiB; loopback socket buffers hold
	// a few MiB at most.
	if got := readWhileAttached(t, m, shells, 2*time.Second); got > 24<<20 {
		t.Fatalf("shell read %d MiB for a connection that read no output", got>>20)
	}
}

// Control for the test above: an honest client that reads and
// acknowledges keeps the output flowing.
func TestReadingClientKeepsOutputFlowing(t *testing.T) {
	ts, shells, _ := floodRig(t, realtime.Config{})
	ws := openFlood(t, ts)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for shells.produced.Load() < 32<<20 {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("after %d KiB: %v", shells.produced.Load()>>10, err)
		}
		if typ != websocket.MessageBinary {
			continue
		}
		f, err := protocol.DecodeFrame(data, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		ack := protocol.AppendFrame(nil, protocol.Frame{Kind: protocol.KindAck, Channel: f.Channel, Seq: f.Seq})
		if err := ws.Write(ctx, websocket.MessageBinary, ack); err != nil {
			t.Fatal(err)
		}
	}
}

// A client that acknowledges only the oldest pending frame now and then
// cannot hold its output window: the frames after it were sent as early,
// so the next oldest is overdue by the same AckTimeout and the stream is
// detached.
func TestAckingOnlyOldestFrameStillDetaches(t *testing.T) {
	const ackTimeout = 300 * time.Millisecond
	cfg := terminal.Config{Flow: terminal.FlowLimits{AckTimeout: ackTimeout}, SweepEvery: 20 * time.Millisecond}
	ts, _, m := floodRigWith(t, cfg, realtime.Config{})
	ws := openFlood(t, ts)

	frames := make(chan uint64, 1024)
	go func() {
		defer close(frames)
		for {
			typ, data, err := ws.Read(context.Background())
			if err != nil {
				return
			}
			if typ != websocket.MessageBinary {
				continue
			}
			if f, err := protocol.DecodeFrame(data, 1<<20); err == nil && f.Kind == protocol.KindOutput {
				frames <- f.Seq
			}
		}
	}()
	tick := time.NewTicker(ackTimeout / 3)
	defer tick.Stop()
	deadline := time.After(10 * ackTimeout)
	for {
		select {
		case <-deadline:
			t.Fatalf("a stream that acknowledges one frame per %v is still attached after %v", ackTimeout/3, 10*ackTimeout)
		case <-tick.C:
		}
		if m.Stats().Attachments == 0 {
			return
		}
		select {
		case seq := <-frames:
			ack := protocol.AppendFrame(nil, protocol.Frame{Kind: protocol.KindAck, Channel: 1, Seq: seq})
			if err := ws.Write(t.Context(), websocket.MessageBinary, ack); err != nil {
				t.Fatal(err)
			}
		default:
		}
	}
}
