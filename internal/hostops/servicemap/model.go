package servicemap

import "time"

// Map is the result of one scan as the page draws it.
type Map struct {
	ScannedAt int64     `json:"scanned_at"`
	Hostname  string    `json:"hostname,omitzero"`
	Root      bool      `json:"root"`
	Unstable  bool      `json:"unstable"`
	Complete  bool      `json:"complete"`
	Sources   []Source  `json:"sources"`
	Nodes     []Node    `json:"nodes"`
	Routes    []Route   `json:"routes"`
	Links     []Link    `json:"links"`
	Ports     []Port    `json:"ports"`
	Findings  []Finding `json:"findings"`
}

// Status says how far one source was read.
type Status string

// States of a source. Only StatusOK and StatusAbsent leave no gap.
const (
	StatusOK          Status = "ok"
	StatusPartial     Status = "partial"
	StatusDenied      Status = "denied"
	StatusUnsupported Status = "unsupported"
	StatusTruncated   Status = "truncated"
	StatusTimeout     Status = "timeout"
	StatusAbsent      Status = "absent"
	StatusAsleep      Status = "asleep"
)

// Source is one thing the map was read from: the container engine, the
// open ports, the configuration of one web server, the certificates.
type Source struct {
	Kind   string `json:"kind"`
	Node   string `json:"node,omitzero"` // the web server a configuration belongs to
	Status Status `json:"status"`
	Files  int    `json:"files,omitzero"`
	Notes  []Note `json:"notes,omitempty"`
}

// Note names one gap of a source: a stable code and where it was found.
type Note struct {
	Code string `json:"code"`
	At   string `json:"at,omitzero"`
}

// Kinds of nodes.
const (
	NodeContainer = "container"
	NodeWebServer = "webserver" // a web server that runs on the host itself
	NodeProgram   = "program"   // a listener of the host that is no container
	NodeRemote    = "remote"    // another machine
	NodeVolume    = "volume"
	// NodeUnknown stands for the listeners of the host whose program the
	// account may not see.
	NodeUnknown = "unknown"
)

// Node is one block of the map.
type Node struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Image    string   `json:"image,omitzero"`
	App      string   `json:"app,omitzero"` // the known service the image belongs to, for its logo
	State    string   `json:"state,omitzero"`
	Health   string   `json:"health,omitzero"`
	ExitCode int      `json:"exit_code,omitzero"`
	Started  string   `json:"started,omitzero"`
	Finished string   `json:"finished,omitzero"`
	Project  string   `json:"project,omitzero"`
	Service  string   `json:"service,omitzero"`
	Proxy    string   `json:"proxy,omitzero"` // the web server it is: nginx, npm, traefik, caddy
	Networks []string `json:"networks,omitempty"`
	Publish  []Bind   `json:"publish,omitempty"`
	// Shares lists the containers in the same network namespace.
	Shares []string `json:"shares,omitempty"`
	// NetOf is the container whose network this one uses; it has none
	// without it.
	NetOf string `json:"net_of,omitzero"`
	// Bind marks a volume that is a directory of the host.
	Bind bool `json:"bind,omitzero"`

	// Account marks a program known only by the account it runs as.
	Account bool `json:"account,omitzero"`
	// Names are the domains in the certificate it answers with, for a
	// block whose configuration was not read.
	Names []string `json:"names,omitempty"`
	Cert  *Cert    `json:"cert,omitempty"`

	onHost bool // uses the network of the host
}

// Bind is one published port of a container.
type Bind struct {
	Address   string `json:"address"`
	HostPort  int    `json:"host_port"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Everyone  bool   `json:"everyone"` // every address of the server
	addressV6 bool
}

// Kinds of routes.
const (
	RouteForward  = "forward"
	RouteStatic   = "static"
	RouteRedirect = "redirect"
)

// Route is one domain and path a web server serves.
type Route struct {
	ID     string `json:"id"`
	Proxy  string `json:"proxy"`
	Kind   string `json:"kind"`
	Domain string `json:"domain"` // empty: every other domain
	Path   string `json:"path"`
	TLS    bool   `json:"tls"`
	// Conditional marks a route with conditions the map does not show.
	Conditional bool   `json:"conditional,omitzero"`
	Target      string `json:"target,omitzero"`
	// To is the node the target was found at; without one Reason says why.
	To     string `json:"to,omitzero"`
	Reason string `json:"reason,omitzero"`
	// Inferred marks a target that follows from the owner of a directory.
	Inferred bool     `json:"inferred,omitzero"`
	Source   Evidence `json:"source"`
	Cert     *Cert    `json:"cert,omitempty"`

	listen  []string // the addresses it answers on, for conflicts
	tlsPort int      // the port of TLS in the network of the web server
	target  target
	site    int    // the site block of a Caddyfile
	block   int    // members of one upstream block share it
	group   string // routes of one group share the load, they do not compete
}

// Evidence is the place an entry was read from.
type Evidence struct {
	File  string `json:"file,omitzero"`
	Line  int    `json:"line,omitzero"`
	Label string `json:"label,omitzero"`
	Node  string `json:"node,omitzero"`
}

// Cert is the certificate the server answers with for a domain.
type Cert struct {
	Status   string `json:"status"` // ok, unchecked
	NotAfter int64  `json:"not_after,omitzero"`
	Matches  bool   `json:"matches"`
	Issuer   string `json:"issuer,omitzero"`

	lifetime time.Duration
}

// Kinds of links.
const (
	LinkMount   = "mount"
	LinkDepends = "depends"
)

// Link joins two nodes beyond the routes: a mounted volume or a start
// dependency declared in Compose, which is no proof of traffic.
type Link struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
	At   string `json:"at,omitzero"`
	// Once marks a start dependency on a job that has to finish first.
	Once bool `json:"once,omitzero"`
}

// Port is one listener of the host.
type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Scope    string `json:"scope"` // all, local, one
	Node     string `json:"node,omitzero"`
	Program  string `json:"program,omitzero"`
	// Assumed marks a web server that was not seen holding the port.
	Assumed bool `json:"assumed,omitzero"`

	process string   // the name of its process, when the account may see it
	service []string // the programs of its service, when they are known
}

// Severities of findings.
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// Finding is one statement about the server. Every one follows from what
// was read; a gap never makes a finding.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Node     string `json:"node,omitzero"`
	Route    string `json:"route,omitzero"`
	Port     int    `json:"port,omitzero"`
	Days     int    `json:"days,omitzero"`
}
