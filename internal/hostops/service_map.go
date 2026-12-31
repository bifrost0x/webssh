package hostops

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
	"github.com/bifrost0x/webssh/internal/hostops/servicemap"
	"github.com/bifrost0x/webssh/internal/principal"
	"github.com/bifrost0x/webssh/internal/realtime/protocol"
	"github.com/bifrost0x/webssh/internal/ssh/remotecmd"
)

// Limits of a service map scan.
const (
	mapTimeout = 15 * time.Second
	// Evaluating a large server takes some hundredths of a second.
	mapBuildTimeout = 3 * time.Second
	mapMaxOutput    = 4 << 20
	mapMaxResult    = 2 << 20
	mapsPerMin      = 10
	mapsAtOnce      = 4
	mapsPerAccount  = 2 // at once, so that one account cannot hold all places
	mapAnswerTime   = 30 * time.Second
)

// ServiceMaps serves the service map of the caller's connected sessions.
// A scan runs one fixed program on a separate channel of the session's
// connection, only on request and never repeated by itself. The result is
// kept nowhere on the server.
type ServiceMaps struct {
	Sessions Sessions
	Switch   ServiceMapSwitch
	Audit    Auditor
	App      func(image string) string // the known service of an image, or ""
	// Machines reads the machines of a virtualization host again, which
	// the page shows beside the map; it returns at once. nil: none.
	Machines func(owner int64, sessionID string)
	Log      *slog.Logger
	now      func() time.Time
	timeout  time.Duration // zero means mapTimeout; tests shorten it

	rate  rateWindow
	busy  busySet
	slots chan struct{}
}

// Routes is servicemap.scan.
func (s *ServiceMaps) Routes() []protocol.Route {
	s.rate.limit, s.rate.window = mapsPerMin, time.Minute
	s.slots = make(chan struct{}, mapsAtOnce)
	spec := protocol.Spec{Async: true, MaxPayload: protocol.SessionSampleMaxPayload, Timeout: mapAnswerTime}
	return []protocol.Route{protocol.Handle(protocol.TypeServiceMapScan, spec, s.scan)}
}

func (s *ServiceMaps) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *ServiceMaps) audit(event string, kv ...any) {
	if s.Audit != nil {
		s.Audit.Security(event, kv...)
	}
}

func (s *ServiceMaps) scan(ctx context.Context, _ protocol.Peer, req protocol.ServiceMapScan) (protocol.ServiceMapResult, error) {
	p, err := principal.Require(ctx)
	if err != nil {
		return protocol.ServiceMapResult{}, err
	}
	no := func(reason string) (protocol.ServiceMapResult, error) {
		return protocol.ServiceMapResult{Reason: reason}, nil
	}
	if s.Switch == nil || !s.Switch.ServiceMapEnabled(ctx) {
		return no("disabled")
	}
	if !validSampleID(req.SessionID) {
		return no("unavailable")
	}
	live, ok := s.Sessions.Live(p.UserID, req.SessionID)
	if !ok || live.Exec == nil {
		return no("unavailable")
	}
	key := strings.ToLower(live.Host) + "\x00" + strconv.Itoa(live.Port)
	if !s.busy.take(key) {
		return no("busy")
	}
	defer s.busy.release(key)
	place := s.place(p.UserID)
	if place == "" {
		return no("occupied")
	}
	defer s.busy.release(place)
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return no("occupied")
	}
	if !s.rate.allow(p.UserID, s.clock()) {
		return no("rate_limited")
	}
	s.audit("SERVICE_MAP_REQUESTED", "user", p.Username, "session_id", req.SessionID, "host", live.Host, "port", live.Port, "ssh_user", live.Username)
	m, reason := s.collect(ctx, live)
	if reason != "" {
		s.audit("SERVICE_MAP_RESULT", "user", p.Username, "session_id", req.SessionID, "outcome", reason)
		return no(reason)
	}
	if !s.Switch.ServiceMapEnabled(ctx) {
		s.audit("SERVICE_MAP_RESULT", "user", p.Username, "session_id", req.SessionID, "outcome", "disabled")
		return no("disabled")
	}
	if s.App != nil {
		for i := range m.Nodes {
			m.Nodes[i].App = s.App(m.Nodes[i].Image)
		}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return protocol.ServiceMapResult{}, err
	}
	if len(raw) > mapMaxResult {
		s.audit("SERVICE_MAP_RESULT", "user", p.Username, "session_id", req.SessionID, "outcome", "too_large")
		return no("too_large")
	}
	s.audit("SERVICE_MAP_RESULT", "user", p.Username, "session_id", req.SessionID, "outcome", "completed", "sources", sourceList(m))
	if s.Machines != nil {
		s.Machines(p.UserID, req.SessionID)
	}
	return protocol.ServiceMapResult{Success: true, Map: raw}, nil
}

// place takes one of the places of an account; "" means all are in use.
// No host has a name that begins with a zero byte.
func (s *ServiceMaps) place(user int64) string {
	for i := range mapsPerAccount {
		key := "\x00" + strconv.FormatInt(user, 10) + "\x00" + strconv.Itoa(i)
		if s.busy.take(key) {
			return key
		}
	}
	return ""
}

// sourceList names what was read and how far: kinds and states only.
func sourceList(m *servicemap.Map) string {
	var list []string
	for _, src := range m.Sources {
		if len(list) < 20 {
			list = append(list, src.Kind+":"+string(src.Status))
		}
	}
	return strings.Join(list, ",")
}

func (s *ServiceMaps) collect(ctx context.Context, live Live) (*servicemap.Map, string) {
	cmd, err := remotecmd.Program(servicemap.Program)
	if err != nil {
		return nil, "unavailable"
	}
	cmd.Timeout, cmd.MaxOutput = cmp.Or(s.timeout, mapTimeout), mapMaxOutput
	sctx, cancel := sessionContext(ctx, live.Done, nil)
	defer cancel()
	res, err := remotecmd.Run(sctx, live.Exec, cmd)
	switch {
	case err == nil:
	case fault.Is(err, fault.Timeout) && len(res.Stdout) > 0:
		// What arrived is shown; the open sections count as cut off.
	case fault.Is(err, fault.Timeout):
		return nil, "timeout"
	case fault.Is(err, fault.ChannelRejected), fault.Is(err, fault.Busy):
		return nil, "resource_shortage"
	default:
		return nil, "unavailable"
	}
	bctx, done := context.WithTimeout(sctx, mapBuildTimeout)
	defer done()
	m, ok := servicemap.Build(bctx, string(res.Stdout), s.clock())
	switch {
	case bctx.Err() != nil:
		return nil, "timeout"
	case !ok:
		return nil, "unsupported"
	}
	if live.Forward != nil {
		m.CheckCertificates(sctx, live.Forward, s.clock())
	}
	return m, ""
}
