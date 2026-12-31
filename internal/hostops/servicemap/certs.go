package servicemap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bifrost0x/webssh/internal/fault"
)

// Dial connects to a listener of the host from the host itself.
type Dial func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)

// Limits of the certificate check.
const (
	maxCertDomains = 30
	certWorkers    = 4
	certTimeout    = 5 * time.Second
	certBudget     = 10 * time.Second
	expiresSoon    = 14 * 24 * time.Hour
	// Automatic renewal starts with a third of the lifetime left. Below a
	// sixth it is overdue, also for certificates that live only hours.
	overdueShare = 6
)

type certJob struct {
	domain string
	addr   netip.AddrPort
	routes []int
}

// CheckCertificates asks the web servers for the certificates of their
// domains. Only listeners the scan found on the host are contacted, and
// the domain is only sent as the name of the handshake, never looked up.
func (m *Map) CheckCertificates(ctx context.Context, dial Dial, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, certBudget)
	defer cancel()
	jobs, left := m.certJobs()
	// Asked at the same time, so that a silent program costs the domains
	// nothing, and entered afterwards: the jobs refer to the map as read.
	name := m.askUnread(ctx, dial, jobs)
	if len(jobs) > 0 || left > 0 {
		m.checkDomains(ctx, dial, jobs, left, now)
	}
	name()
}

func (m *Map) checkDomains(ctx context.Context, dial Dial, jobs []certJob, left int, now time.Time) {
	src := Source{Kind: "certificates", Status: StatusOK}
	if left > 0 {
		src.Status = StatusPartial
		src.Notes = append(src.Notes, Note{Code: "cert_no_listener", At: itoa(left)})
	}
	if len(jobs) > maxCertDomains {
		src.Status = StatusPartial
		src.Notes = append(src.Notes, Note{Code: "cert_limit", At: itoa(len(jobs) - maxCertDomains)})
		jobs = jobs[:maxCertDomains]
	}
	results := make([]*Cert, len(jobs))
	refused := make([]bool, len(jobs))
	next := make(chan int)
	var wg sync.WaitGroup
	for range certWorkers {
		wg.Go(func() {
			for i := range next {
				results[i], refused[i] = readCert(ctx, dial, jobs[i])
			}
		})
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()
	failed := 0
	for i, j := range jobs {
		c := results[i]
		if c.Status != "ok" {
			failed++
		}
		for _, r := range j.routes {
			m.Routes[r].Cert = c
		}
		m.certFinding(j, c, now)
	}
	switch {
	case len(jobs) > 0 && !slices.Contains(refused, false):
		src.Status = StatusDenied
	case failed > 0:
		src.Status = StatusPartial
		src.Notes = append(src.Notes, Note{Code: "cert_failed", At: itoa(failed)})
	}
	m.Sources = append(m.Sources, src)
	m.sortFindings()
	m.complete()
}

func (m *Map) certFinding(j certJob, c *Cert, now time.Time) {
	if c.Status != "ok" {
		return
	}
	left := time.Unix(c.NotAfter, 0).Sub(now)
	f := Finding{Route: m.Routes[j.routes[0]].ID}
	switch {
	case left <= 0:
		f.Code, f.Severity = "cert_expired", SeverityCritical
	case !c.Matches:
		f.Code, f.Severity = "cert_mismatch", SeverityWarning
	case left < min(expiresSoon, c.lifetime/overdueShare):
		f.Code, f.Severity, f.Days = "cert_expires", SeverityWarning, int(left/(24*time.Hour))
	default:
		return
	}
	m.Findings = append(m.Findings, f)
}

// certJobs lists every domain with TLS once per listener. left counts the
// domains without a listener that was found.
func (m *Map) certJobs() (jobs []certJob, left int) {
	index := map[string]int{}
	missing := map[string]bool{}
	doors := m.doors()
	for i, r := range m.Routes {
		if !r.TLS || r.tlsPort == 0 || r.Domain == "" || strings.ContainsAny(r.Domain, "*~^ ") || !validHost(r.Domain) {
			continue
		}
		addr, ok := doors.of(r)
		if !ok {
			missing[r.Domain] = true
			continue
		}
		key := r.Domain + " " + addr.String()
		if at, known := index[key]; known {
			jobs[at].routes = append(jobs[at].routes, i)
			continue
		}
		index[key] = len(jobs)
		jobs = append(jobs, certJob{domain: r.Domain, addr: addr, routes: []int{i}})
	}
	return jobs, len(missing)
}

// readCert reads the leaf certificate for one domain. refused reports
// that the SSH server does not forward connections.
func readCert(ctx context.Context, dial Dial, j certJob) (c *Cert, refused bool) {
	unchecked := &Cert{Status: "unchecked"}
	ctx, cancel := context.WithTimeout(ctx, certTimeout)
	defer cancel()
	raw, err := dial(ctx, j.addr)
	if err != nil {
		return unchecked, fault.Is(err, fault.JumpForwardingRefused)
	}
	defer func() { _ = raw.Close() }()
	// A forwarded channel has no deadlines; closing it ends the handshake.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	leaf := presentedLeaf(ctx, raw, j.domain, nil)
	if leaf == nil {
		return unchecked, false
	}
	c = describe(leaf)
	c.Matches = leaf.VerifyHostname(j.domain) == nil
	return c, false
}

func describe(leaf *x509.Certificate) *Cert {
	issuer := leaf.Issuer.CommonName
	if len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	return &Cert{Status: "ok", NotAfter: leaf.NotAfter.Unix(), lifetime: leaf.NotAfter.Sub(leaf.NotBefore), Issuer: clean(issuer, 80)}
}

// presentedLeaf returns the certificate a server presents for a domain,
// also when the check against the roots (nil: those of the system) fails:
// an issuer nobody trusts is a result here. Nothing is sent afterwards.
func presentedLeaf(ctx context.Context, raw net.Conn, domain string, roots *x509.CertPool) *x509.Certificate {
	var chain []*x509.Certificate
	err := tls.Client(raw, &tls.Config{
		ServerName: domain,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
		VerifyConnection: func(s tls.ConnectionState) error {
			chain = s.PeerCertificates
			return nil
		},
	}).HandshakeContext(ctx)
	if rejected, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		chain = rejected.UnverifiedCertificates
	}
	if len(chain) == 0 {
		return nil
	}
	return chain[0]
}
