package diagnose

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

const (
	// SlowDNS is the DNS lookup observation threshold.
	// DNS finishes before the TCP dial, so it cannot use the round-trip estimate.
	// A slower lookup is noted and does not change the phase status.
	SlowDNS = 500 * time.Millisecond
	// HandshakeMultiple is how many TCP connect times a TLS handshake may take
	// before it is noted. TLS 1.2 costs about two round trips; three leaves one
	// round trip of slack for certificate work.
	HandshakeMultiple = 3
	// HandshakeFloor is the shortest handshake that can be noted.
	// A sub-millisecond connect would otherwise turn 3× into a few hundred
	// microseconds and flag a loopback handshake.
	HandshakeFloor = 50 * time.Millisecond
	// ProcessingMultiple is how many TCP connect times of server work are
	// allowed after one round trip has been subtracted from the first byte.
	ProcessingMultiple = 2
	// ProcessingFloor is the shortest server-processing time that can be noted.
	// Below this, the remainder is ordinary server work on a fast path, and a
	// sub-millisecond connect cannot flag it.
	ProcessingFloor = 500 * time.Millisecond

	// ObsSlowDNS is the observation id for a DNS lookup over SlowDNS.
	ObsSlowDNS = "obs.slow_dns"
	// ObsSlowTLS is the observation id for a handshake over the connect-time multiple.
	ObsSlowTLS = "obs.slow_tls"
	// ObsSlowProcessing is the observation id for server time over the connect-time multiple.
	ObsSlowProcessing = "obs.slow_processing"
	// ObsProxy is the observation id for a set proxy variable.
	ObsProxy = "obs.proxy"
	// ObsDateSkew is the observation id for Date skew the TLS sentence did not already state.
	ObsDateSkew = "obs.date_skew"
	// ObsNoLocalIPv6 is the observation id when IPv6 addresses were not dialed
	// because this host has no global IPv6 route and IPv4 connected.
	ObsNoLocalIPv6 = "obs.no_local_ipv6"
	// ObsCertDiffers is the observation id when addresses presented different leaf certificates.
	ObsCertDiffers = "obs.cert_differs"
)

// ObservationCodes returns the observation ids in the order the report prints them.
func ObservationCodes() []string {
	return []string{ObsSlowDNS, ObsSlowTLS, ObsSlowProcessing, ObsProxy, ObsDateSkew, ObsNoLocalIPv6, ObsCertDiffers}
}

// Phase is one phase's status, code, and duration.
type Phase struct {
	// Present is set when the phase result was in the input.
	Present bool
	// Status is PASS, WARN, FAIL, or SKIP.
	Status check.Status
	// Code is the stable dotted outcome.
	Code string
	// Duration is how long the phase took.
	Duration time.Duration
}

// DNSFacts is the DNS phase as typed fields.
type DNSFacts struct {
	Phase
	// AClass and AAAAClass are the per-family class constants.
	AClass string
	// AAAAClass is the AAAA class constant.
	AAAAClass string
	// ARCode and AAAARCode are DNS RCODE names from a fixed set.
	ARCode string
	// AAAARCode is the AAAA RCODE name.
	AAAARCode string
}

// TCPFacts is the TCP phase as typed fields.
type TCPFacts struct {
	Phase
	// NoLocalIPv6 is set when IPv6 addresses were not dialed because this host
	// has no global IPv6 route and another family connected.
	NoLocalIPv6 bool
	// Dialed is how many addresses were dialed.
	Dialed int
	// Failed are the addresses that did not connect.
	Failed []BadAddress
	// OnlyFamily is v4 or v6 when a flag limited the run to one family.
	OnlyFamily string
}

// BadAddress is one address that did worse than the others.
type BadAddress struct {
	// IP is the address without its port.
	IP string
	// Class is the TCP outcome or TLS class id.
	Class string
}

// TLSFacts is the TLS phase as typed fields.
type TLSFacts struct {
	Phase
	// Class is the TLS classification id, such as expired.
	Class string
	// Insecure is set when --insecure downgraded verification.
	Insecure bool
	// Days is days until the leaf expires. Nil when unknown.
	Days *int
	// Protocol is a negotiated version from a fixed set, such as TLS 1.0.
	Protocol string
	// Names are DNS and IP subject alternative names. URIs are omitted.
	Names []string
	// Checked is how many addresses were handshaken, when more than one was.
	Checked int
	// Worse are the addresses that did worse than the one the row describes.
	Worse []BadAddress
	// Certs is how many different leaf certificates the addresses presented.
	Certs int
}

// HTTPFacts is the HTTP phase as typed fields.
type HTTPFacts struct {
	Phase
	// StatusCode is the final response code. Zero when there was none.
	StatusCode int
	// Downgrade is set when an https request was followed by an http URL.
	Downgrade bool
	// Insecure is set when a later hop failed verification and --insecure continued.
	Insecure bool
	// RetryAfter is set when the response included that header. The value is not kept.
	RetryAfter bool
	// Proxy lists HTTP_PROXY, HTTPS_PROXY, and NO_PROXY when those variables were set.
	Proxy []string
	// DateKnown is set when a Date header was parsed.
	DateKnown bool
	// DateSkewed is set when the absolute skew exceeded the HTTP threshold.
	DateSkewed bool
	// Skew is local time minus the Date header. Positive means this clock is ahead.
	Skew time.Duration
	// TTFB is the final hop's time to first byte.
	TTFB time.Duration
}

// Facts is everything the diagnosis function may read.
type Facts struct {
	// Interrupted is set when a phase was skipped because the run was cancelled.
	Interrupted bool
	// DNS is the DNS phase.
	DNS DNSFacts
	// TCP is the TCP phase.
	TCP TCPFacts
	// TLS is the TLS phase.
	TLS TLSFacts
	// HTTP is the HTTP phase.
	HTTP HTTPFacts
}

// Collect builds Facts from phase results.
// It copies codes, classes, durations, and host-shaped names. It does not copy
// URLs, header values, error text, or summaries.
func Collect(results []check.Result) Facts {
	var f Facts
	for _, res := range results {
		if reasonOf(res.Details) == "interrupted" {
			f.Interrupted = true
		}
		switch res.Name {
		case "dns":
			f.DNS = collectDNS(res)
		case "tcp":
			f.TCP = collectTCP(res)
		case "tls":
			f.TLS = collectTLS(res)
		case "http":
			f.HTTP = collectHTTP(res)
		}
	}
	return f
}

func collectDNS(res check.Result) DNSFacts {
	out := DNSFacts{Phase: phaseOf(res, deriveDNS(res))}
	det, ok := res.Details.(dns.Details)
	if !ok {
		return out
	}
	for _, q := range det.Queries {
		switch q.Type {
		case "A":
			out.AClass = q.Class
			out.ARCode = knownRCode(q.RCode)
		case "AAAA":
			out.AAAAClass = q.Class
			out.AAAARCode = knownRCode(q.RCode)
		}
	}
	return out
}

func collectTCP(res check.Result) TCPFacts {
	out := TCPFacts{Phase: phaseOf(res, deriveTCP(res))}
	det, ok := res.Details.(tcp.Details)
	if !ok {
		return out
	}
	out.NoLocalIPv6 = out.Status == check.StatusPass && len(det.NotTried) > 0
	out.OnlyFamily = det.OnlyFamily
	out.Dialed = len(det.Attempts)
	for _, a := range det.Attempts {
		if a.Outcome != tcp.OutcomeConnected {
			out.Failed = append(out.Failed, BadAddress{IP: ipOf(a.Address), Class: a.Outcome})
		}
	}
	return out
}

func collectTLS(res check.Result) TLSFacts {
	out := TLSFacts{Phase: phaseOf(res, deriveTLS(res))}
	det, ok := res.Details.(tlsdiag.Details)
	if !ok {
		return out
	}
	out.Class = det.Class
	out.Insecure = det.Insecure
	out.Protocol = knownProtocol(det.Protocol)
	if det.DaysToExpiry != nil {
		days := *det.DaysToExpiry
		out.Days = &days
	}
	if len(det.Certificates) > 0 {
		out.Names = hostNames(det.Certificates[0].SANs)
	}
	collectAddresses(&out, det)
	return out
}

func collectAddresses(out *TLSFacts, det tlsdiag.Details) {
	var described check.Status
	leaves := map[string]struct{}{}
	for _, a := range det.Addresses {
		if a.Address == det.Address {
			described = a.Status
		}
		if a.FingerprintSHA256 != "" {
			leaves[a.FingerprintSHA256] = struct{}{}
		}
	}
	out.Checked = len(det.Addresses)
	out.Certs = len(leaves)
	for _, a := range det.Addresses {
		if a.Status != described && a.Status != check.StatusPass {
			out.Worse = append(out.Worse, BadAddress{IP: ipOf(a.Address), Class: a.Class})
		}
	}
}

// ipOf returns the IP in host:port, or empty when it is not one.
func ipOf(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	return addr.WithZone("").String()
}

func collectHTTP(res check.Result) HTTPFacts {
	out := HTTPFacts{Phase: phaseOf(res, deriveHTTP(res))}
	det, ok := res.Details.(httpdiag.Details)
	if !ok {
		return out
	}
	out.StatusCode = det.StatusCode
	out.Downgrade = det.Downgrade
	out.Insecure = det.InsecureTLS
	out.RetryAfter = headerNamed(det.Headers, "Retry-After")
	out.Proxy = knownProxy(det.ProxyEnv)
	out.TTFB = det.TTFB
	if det.Date != nil {
		out.DateKnown = true
		out.DateSkewed = det.Date.Skewed
		out.Skew = det.Date.Skew
	}
	return out
}

func phaseOf(res check.Result, derived string) Phase {
	code := res.Code
	if code == "" {
		code = derived
	}
	if code == "" && (res.Status == check.StatusFail || res.Status == check.StatusWarn) {
		code = res.Name + ".unclassified"
	}
	return Phase{
		Present:  true,
		Status:   res.Status,
		Code:     code,
		Duration: res.Duration,
	}
}

func deriveDNS(res check.Result) string {
	det, ok := res.Details.(dns.Details)
	if !ok {
		return ""
	}
	if res.Status == check.StatusSkip && det.Reason == dns.ReasonIPLiteral {
		return "dns.ip_literal"
	}
	var aClass, aaaaClass, aR, aaaaR string
	for _, q := range det.Queries {
		switch q.Type {
		case "A":
			aClass, aR = q.Class, q.RCode
		case "AAAA":
			aaaaClass, aaaaR = q.Class, q.RCode
		}
	}
	if aClass == "" && aaaaClass == "" {
		return ""
	}
	switch res.Status {
	case check.StatusPass:
		return "dns.ok"
	case check.StatusWarn:
		return "dns.partial"
	case check.StatusFail:
		return dnsFailCode(aClass, aaaaClass, aR, aaaaR)
	default:
		return ""
	}
}

func dnsFailCode(aClass, aaaaClass, aR, aaaaR string) string {
	if aClass == aaaaClass {
		switch aClass {
		case dns.ClassNXDOMAIN:
			return "dns.nxdomain"
		case dns.ClassNodata:
			return "dns.nodata"
		case dns.ClassTimeout:
			return "dns.timeout"
		case dns.ClassNetwork:
			return "dns.network"
		case dns.ClassServfail:
			if aR == "REFUSED" && aaaaR == "REFUSED" {
				return "dns.refused"
			}
			return "dns.servfail"
		case dns.ClassCNAMELoop:
			return "dns.cname_loop"
		case dns.ClassCNAMELimit:
			return "dns.cname_limit"
		case dns.ClassDegradedNotFound:
			return "dns.degraded"
		}
	}
	return "dns.mixed"
}

func deriveTCP(res check.Result) string {
	det, ok := res.Details.(tcp.Details)
	if !ok || len(det.Attempts) == 0 {
		return ""
	}
	return tcp.CodeFor(det.Attempts)
}

func deriveTLS(res check.Result) string {
	det, ok := res.Details.(tlsdiag.Details)
	if !ok || det.Class == "" {
		return ""
	}
	return "tls." + det.Class
}

func deriveHTTP(res check.Result) string {
	det, ok := res.Details.(httpdiag.Details)
	if !ok || det.StatusCode == 0 {
		return ""
	}
	return httpdiag.CodeFor(det.StatusCode, det.Downgrade, det.InsecureTLS, true)
}

func reasonOf(v any) string {
	switch d := v.(type) {
	case dns.Details:
		return d.Reason
	case tcp.Details:
		return d.Reason
	case tlsdiag.Details:
		return d.Reason
	case httpdiag.Details:
		return d.Reason
	default:
		return ""
	}
}

func knownRCode(s string) string {
	switch s {
	case "NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "NOTIMP":
		return s
	default:
		return ""
	}
}

func knownProtocol(s string) string {
	switch s {
	case "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3":
		return s
	default:
		return ""
	}
}

func knownProxy(names []string) []string {
	var out []string
	for _, name := range names {
		switch name {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY":
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func headerNamed(headers []httpdiag.Header, name string) bool {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

func hostNames(sans []string) []string {
	var out []string
	for _, name := range sans {
		if hostLike(name) {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hostLike(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.ContainsAny(s, "/?#@ \t\\\"'<>%") {
		return false
	}
	for _, r := range s {
		switch {
		case r > 127:
			return false
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == ':' || r == '_':
		default:
			return false
		}
	}
	return true
}
