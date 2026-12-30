package servicemap

import (
	json "encoding/json/v2"
	"net/netip"
	"slices"
	"strings"
)

// container is what the engine reports about one container, reduced to the
// fields collect.sh asks for.
type container struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Image    string `json:"image"`
	State    string `json:"state"`
	Started  string `json:"started"`
	Finished string `json:"finished"`
	Exit     int    `json:"exit"`
	Health   string `json:"health"`
	NetMode  string `json:"netmode"`
	// The lists end with a null, the separator of the template.
	Networks   []*network           `json:"networks"`
	Ports      map[string][]binding `json:"ports"`
	Bindings   map[string][]binding `json:"bindings"`
	ExtraHosts []string             `json:"extrahosts"`
	Mounts     []*mount             `json:"mounts"`
	Labels     [][]string           `json:"labels"`
	Options    []*string            `json:"options"`
	EnvNames   []*string            `json:"envnames"`

	labels map[string]string
	// The ports the engine forwards and those a stopped container publishes
	// when it runs, both sorted.
	forwards, declares []Bind
	nets               map[string]bool // names of its networks
}

type network struct {
	Name    string   `json:"name"`
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	IP      string   `json:"ip"`
	IP6     string   `json:"ip6"`
}

type binding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

type mount struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	Source string `json:"source"`
	Target string `json:"target"`
}

func (c *container) running() bool  { return c.State == "running" }
func (c *container) nodeID() string { return "c:" + c.ID[:12] }

// repository is the image name without registry, tag and digest.
func (c *container) repository() string {
	name, _, _ := strings.Cut(c.Image, "@")
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name = name[:i]
	}
	return strings.ToLower(name)
}

// base is the last element of the image name.
func (c *container) base() string {
	r := c.repository()
	return r[strings.LastIndexByte(r, '/')+1:]
}

// engineFacts are the containers of the engine.
type engineFacts struct {
	status     Status
	containers []*container
	unstable   bool
}

func (e engineFacts) read() bool { return e.status == StatusOK }

// parseEngine reads one JSON object per container and the second listing
// (lines with "="), which must show the same containers in the same state.
func parseEngine(s *section) engineFacts {
	if s == nil {
		return engineFacts{status: StatusTruncated}
	}
	e := engineFacts{status: s.status}
	first := map[string]string{}
	second := map[string]string{}
	for _, line := range s.lines {
		if rest, ok := strings.CutPrefix(line, "="); ok {
			id, state, _ := strings.Cut(rest, " ")
			second[id] = state
			continue
		}
		if !strings.HasPrefix(line, "{") {
			continue
		}
		if len(e.containers) >= maxContainers {
			e.status = StatusTruncated
			break
		}
		c := &container{}
		if err := json.Unmarshal([]byte(line), c); err != nil || !fullID(c.ID) {
			e.status = StatusPartial
			continue
		}
		c.normalize()
		first[c.ID] = c.State + " " + c.Started
		e.containers = append(e.containers, c)
	}
	switch {
	case e.status != StatusOK:
	case s.skipped:
		// A container with a description beyond the limit was left out.
		e.status = StatusTruncated
	case s.count != len(e.containers):
		// A container that ended meanwhile is a change, not a gap of rights.
		e.status, e.unstable = StatusPartial, true
	}
	if len(first) != len(second) {
		e.unstable = e.unstable || e.status == StatusOK
	}
	for id, state := range first {
		if again, ok := second[id]; ok && again != state || !ok && e.status == StatusOK {
			e.unstable = true
		}
	}
	slices.SortFunc(e.containers, func(a, b *container) int { return strings.Compare(a.Name, b.Name) })
	return e
}

func fullID(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

func (c *container) normalize() {
	c.Name = strings.TrimPrefix(c.Name, "/")
	c.Networks = slices.DeleteFunc(c.Networks, func(n *network) bool { return n == nil })
	c.Mounts = slices.DeleteFunc(c.Mounts, func(m *mount) bool { return m == nil })
	c.Options = slices.DeleteFunc(c.Options, func(o *string) bool { return o == nil })
	c.EnvNames = slices.DeleteFunc(c.EnvNames, func(o *string) bool { return o == nil })
	c.forwards, c.declares = binds(c.Ports), binds(c.Bindings)
	c.labels = map[string]string{}
	for _, l := range c.Labels {
		if len(l) == 2 {
			c.labels[l[0]] = l[1]
		}
	}
	c.Labels = nil
}

func binds(ports map[string][]binding) []Bind {
	var out []Bind
	for key, list := range ports {
		number, proto, _ := strings.Cut(key, "/")
		port := atoi(number)
		for _, b := range list {
			hostPort := atoi(b.HostPort)
			if port <= 0 || hostPort <= 0 {
				continue
			}
			addr, err := netip.ParseAddr(b.HostIP)
			v6 := err == nil && addr.Is6()
			out = append(out, Bind{Address: clean(b.HostIP, 45), HostPort: hostPort, Port: port, Protocol: clean(proto, 8),
				Everyone: err != nil && b.HostIP == "" || err == nil && addr.IsUnspecified(), addressV6: v6})
		}
	}
	slices.SortFunc(out, func(a, b Bind) int {
		if a.HostPort != b.HostPort {
			return a.HostPort - b.HostPort
		}
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.Protocol+a.Address, b.Protocol+b.Address)
	})
	return out
}

// covers reports whether a connection to addr reaches the published port.
func (b Bind) covers(addr netip.Addr) bool {
	if b.Address == "" {
		return true
	}
	own, err := netip.ParseAddr(b.Address)
	if err != nil {
		return false
	}
	if own.IsUnspecified() {
		return own.Is4() == addr.Is4()
	}
	return own == addr
}

// lowestPort is the port Traefik takes without a port label: the lowest
// one the image or the container exposes.
func (c *container) lowestPort() int {
	low := 0
	for key := range c.Ports {
		number, proto, _ := strings.Cut(key, "/")
		if n := atoi(number); proto == "tcp" && n > 0 && (low == 0 || n < low) {
			low = n
		}
	}
	return low
}

func (c *container) node() Node {
	n := Node{ID: c.nodeID(), Kind: NodeContainer, Name: clean(c.Name, 128), Image: clean(c.Image, 200), State: clean(c.State, 20),
		Health: clean(c.Health, 20), Project: clean(c.labels["com.docker.compose.project"], 128), Service: clean(c.labels["com.docker.compose.service"], 128)}
	if n.Health == "none" {
		n.Health = ""
	}
	if c.running() {
		n.Started, n.Publish = clean(c.Started, 40), c.forwards
	} else {
		n.Finished, n.ExitCode = clean(c.Finished, 40), c.Exit
	}
	for _, v := range c.Networks {
		n.Networks = append(n.Networks, clean(v.Name, 128))
	}
	return n
}
