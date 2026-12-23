package testserver

import (
	"runtime"
	"strings"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

const (
	// CookieCanary is not a token shape. It is only safe because cookies are dropped.
	CookieCanary = "netdiag-cookie-canary-9f3e2a"
	// HostileServer is a Server header with bidi marks.
	// An ESC byte is illegal in an HTTP field value, so the client would
	// reject the response before the sanitizer runs. The certificate subject
	// carries the ESC and the same bidi marks.
	HostileServer = "edge\u202e\u2066box"
	// HostileCN is the same sequence used as a certificate common name.
	HostileCN = "edge\x1b[31m\u202e\u2066box"

	hostMixed   = "mixed.test"
	hostDiffers = "differs.test"

	fastTimeout = 2 * time.Second
	slowTimeout = 150 * time.Millisecond
)

// TokenCanary is a token-shaped secret the canary scenario echoes.
// It is built at runtime so the source contains no token literal.
func TokenCanary() string {
	return "ghp_" + strings.Repeat("Canary", 4)
}

// PhaseExpect is the status and code one phase should report.
type PhaseExpect struct {
	// Status is PASS, WARN, FAIL, or SKIP.
	Status check.Status
	// Code is the stable phase code.
	Code string
}

// Scenario is one fault the registry can reach.
type Scenario struct {
	// Name is the stable scenario id.
	Name string
	// Description is one line for the manifest and the docs.
	Description string
	// URL is the check target, filled in after listen.
	URL string
	// Timeout is the per-phase budget the end-to-end test should pass.
	Timeout time.Duration
	// Extra are check flags after the shared resolver and CA flags.
	Extra []string
	// LinuxOnly skips the scenario with a reason on other operating systems.
	LinuxOnly bool
	// NeedsV6 skips the scenario when the IPv6 listener did not bind.
	NeedsV6 bool
	// V6 reports that the IPv6 listener bound. SkipReason reads it.
	V6 bool
	// Local reports that DNS answers with a loopback IPv4 address.
	// The full-backlog blackhole listens on 127.0.0.1. SkipReason reads it.
	Local bool
	// NeedsDrop skips the scenario unless an iptables DROP rule was installed.
	NeedsDrop bool
	// Drop reports that the DROP rule is installed. SkipReason reads it.
	Drop bool
	// NeedsV6Drop skips the scenario unless an ip6tables DROP rule was installed.
	NeedsV6Drop bool
	// V6Drop reports that the ip6tables rule is installed. SkipReason reads it.
	V6Drop bool
	// Hostile means the output must not contain escape or bidi characters.
	Hostile bool
	// Canaries must be absent from stdout, stderr, and the JSON document.
	Canaries []string
	// WantHeader is a response header name that must appear in the JSON details.
	WantHeader string
	// Hops is the redirect length to assert. Zero means do not assert.
	Hops int
	// DNS, TCP, TLS, and HTTP are the expected phase results.
	DNS  PhaseExpect
	TCP  PhaseExpect
	TLS  PhaseExpect
	HTTP PhaseExpect
	// Diagnosis is the expected diagnosis code.
	Diagnosis string
	// Exit is the expected process exit code.
	Exit int

	host       string
	dns        dnsKind
	cert       string
	subject    string
	listen     string
	dropReason string
	v6Reason   string
}

// SkipReason is empty when the scenario should run.
func (s Scenario) SkipReason() string {
	if s.LinuxOnly && runtime.GOOS != "linux" {
		return "full-backlog TCP blackhole runs on Linux only"
	}
	if s.LinuxOnly && !s.Local {
		return "full-backlog blackhole listens on 127.0.0.1; the advertised address is not loopback"
	}
	if s.NeedsV6 && !s.V6 {
		return "IPv6 listener did not bind"
	}
	if s.NeedsDrop && !s.Drop {
		if s.dropReason != "" {
			return s.dropReason
		}
		return "iptables DROP was not applied"
	}
	if s.NeedsV6Drop && !s.V6Drop {
		if s.v6Reason != "" {
			return s.v6Reason
		}
		return "IPv6 drop rule was not applied"
	}
	return ""
}

func catalog() []Scenario {
	ok := expectPass()
	return []Scenario{
		dnsOnly("dns-nxdomain", "NXDOMAIN for both families", "nxdomain.test", dnsNXDOMAIN, dnsFail("dns.nxdomain")),
		dnsOnly("dns-nodata", "NOERROR with no address records", "nodata.test", dnsNodata, dnsFail("dns.nodata")),
		dnsOnly("dns-servfail", "SERVFAIL for both families", "servfail.test", dnsServfail, dnsFail("dns.servfail")),
		dnsOnly("dns-refused", "REFUSED for both families", "refused.test", dnsRefused, dnsFail("dns.refused")),
		dnsOnly("dns-silence", "resolver accepts the query and does not answer", "silence.test", dnsSilence, dnsFail("dns.timeout")).slow(),
		https("dns-truncated", "truncated UDP answer completed over TCP", "trunc.test", dnsTrunc, ok),
		https("dns-cname", "CNAME chain that resolves", "chain.test", dnsCNAME, ok),
		dnsOnly("dns-cname-loop", "CNAME records that point at each other", "loop.test", dnsLoop, dnsFail("dns.cname_loop")),
		https("dns-a-only", "A record and NODATA for AAAA", "aonly.test", dnsA, ok),
		https("dns-aaaa-only", "AAAA record and NODATA for A", "aaaa.test", dnsAAAA, ok).v6(),
		https("dns-dual", "A and AAAA on loopback", "dual.test", dnsDual, ok).v6(),

		special("tcp-refused", "nothing listens on the port", "refused-tcp.test", "refused", dnsA, tcpFail("tcp.refused")),
		special("tcp-blackhole", "full accept queue drops the next handshake", "blackhole.test", "blackhole", dnsA, tcpFail("tcp.timeout")).slow().linux(),
		special("tcp-drop", "iptables DROP; the handshake never completes", "drop.test", "drop", dnsA, tcpFail("tcp.timeout")).dropRule(),
		special("tcp-v6-blackhole", "IPv6 packets are dropped and IPv4 connects", "v6blackhole.test", "v6drop", dnsBrokenV6, tcpWarn("tcp.v6_no_response")).v6drop(),
		special("tcp-reset", "accept then RST; the TCP handshake has already finished", "reset-accept.test", "reset", dnsA, tlsFail("tls.closed")),

		cert("tls-expired", "leaf notAfter is in the past", "expired.test", "expired", tlsFail("tls.expired")),
		cert("tls-not-yet-valid", "leaf notBefore is in the future", "notyet.test", "notyet", tlsFail("tls.not_yet_valid")),
		cert("tls-self-signed", "leaf signed itself", "self.test", "self", tlsFail("tls.self_signed")),
		cert("tls-wrong-host", "certificate is valid for a different name", "wrong.test", "wrong", tlsFail("tls.hostname_mismatch")),
		cert("tls-incomplete-chain", "leaf without its intermediate", "chainmiss.test", "incomplete", tlsFail("tls.incomplete_chain")),
		special("tls-plain-http", "HTTP response on the TLS port", "plain.test", "plain", dnsA, tlsFail("tls.plain_http")),
		cert("tls-legacy", "server offers only TLS 1.0; the client reports that as a warning", "legacy.test", "legacy", tlsWarn("tls.legacy_protocol")),
		https("tls-mixed-address", "IPv4 serves a valid certificate and IPv6 an expired one", hostMixed, dnsDual, tlsPartial()).v6(),
		https("tls-cert-differs", "each family serves its own valid certificate", hostDiffers, dnsDual, ok).v6(),
		cert("tls-no-cipher", "server offers no cipher the client shares", "nocipher.test", "nocipher", tlsFail("tls.no_shared_cipher")),
		special("tls-alert", "server sends a fatal TLS alert", "alert.test", "alert", dnsA, tlsFail("tls.alert")),
		special("tls-reset-handshake", "RST after the client hello", "reset-hs.test", "reseths", dnsA, tlsFail("tls.closed")),
		special("tls-stall", "handshake that never proceeds", "stall-hs.test", "stallhs", dnsA, tlsFail("tls.timeout")).slow(),

		https("http-200", "HTTPS 200 through the real pipeline", "ok.test", dnsA, ok),
		https("http-cross-origin", "301 to another host that returns 200", "cross.test", dnsA, ok).hops(2),
		https("http-same-origin", "301 to another path on the same host", "same.test", dnsA, ok).hops(2),
		https("http-loop", "redirect to the same URL", "loop-http.test", dnsA, httpFail("http.redirect_loop")),
		https("http-downgrade", "https redirect to http", "down.test", dnsA, httpWarn("http.downgrade")),
		https("http-401", "401 Unauthorized", "s401.test", dnsA, httpWarn("http.status_401")),
		https("http-403", "403 Forbidden", "s403.test", dnsA, httpWarn("http.status_403")),
		https("http-404", "404 Not Found", "s404.test", dnsA, httpWarn("http.status_404")),
		https("http-429", "429 with Retry-After", "s429.test", dnsA, httpWarn("http.status_429")).header("Retry-After"),
		https("http-500", "500 Internal Server Error", "s500.test", dnsA, httpWarn("http.status_500")),
		https("http-502", "502 Bad Gateway", "s502.test", dnsA, httpWarn("http.status_502")),
		https("http-503", "503 with Retry-After", "s503.test", dnsA, httpWarn("http.status_503")).header("Retry-After"),
		https("http-504", "504 Gateway Timeout", "s504.test", dnsA, httpWarn("http.status_504")),
		https("http-close-redirect", "Connection: close and then a 200", "close.test", dnsA, ok).hops(2),
		https("http-stall", "accepted request with no response bytes", "stall.test", dnsA, httpFail("http.timeout")).slow(),
		https("http-reset-body", "RST after a partial response", "midreset.test", dnsA, httpFail("http.failed")),
		https("hostile", "escape and bidi sequences in Server and the certificate subject", "hostile.test", dnsA, ok).hostile(),
		https("canary", "secrets in Location, an allowlisted header, and Set-Cookie", "canary.test", dnsA, ok).canary().hops(2),
	}
}

func (s Scenario) slow() Scenario {
	s.Timeout = slowTimeout
	return s
}

func (s Scenario) linux() Scenario {
	s.LinuxOnly = true
	return s
}

func (s Scenario) v6() Scenario {
	s.NeedsV6 = true
	return s
}

func (s Scenario) dropRule() Scenario {
	s.NeedsDrop = true
	return s
}

func (s Scenario) v6drop() Scenario {
	s.NeedsV6Drop = true
	s.cert = "valid"
	return s
}

func (s Scenario) hops(n int) Scenario {
	s.Hops = n
	return s
}

func (s Scenario) header(name string) Scenario {
	s.WantHeader = name
	return s
}

func (s Scenario) hostile() Scenario {
	s.Hostile = true
	s.subject = HostileCN
	s.Extra = []string{"-v"}
	return s
}

func (s Scenario) canary() Scenario {
	s.Canaries = []string{TokenCanary(), CookieCanary}
	s.Extra = []string{"-v"}
	return s
}

func dnsOnly(name, desc, host string, kind dnsKind, exp expect) Scenario {
	return Scenario{
		Name: name, Description: desc, host: host, dns: kind, listen: "dns",
		Timeout: fastTimeout,
		DNS:     exp.DNS, TCP: exp.TCP, TLS: exp.TLS, HTTP: exp.HTTP,
		Diagnosis: exp.Diagnosis, Exit: exp.Exit,
	}
}

func https(name, desc, host string, kind dnsKind, exp expect) Scenario {
	sc := dnsOnly(name, desc, host, kind, exp)
	sc.listen = "https"
	sc.cert = "valid"
	return sc
}

func cert(name, desc, host, kind string, exp expect) Scenario {
	sc := https(name, desc, host, dnsA, exp)
	sc.cert = kind
	return sc
}

func special(name, desc, host, listen string, kind dnsKind, exp expect) Scenario {
	sc := dnsOnly(name, desc, host, kind, exp)
	sc.listen = listen
	return sc
}

type expect struct {
	DNS, TCP, TLS, HTTP PhaseExpect
	Diagnosis           string
	Exit                int
}

func phase(status check.Status, code string) PhaseExpect {
	return PhaseExpect{Status: status, Code: code}
}

func skipped(name string) PhaseExpect {
	return phase(check.StatusSkip, name+".skipped")
}

func expectPass() expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusPass, "tcp.ok"),
		TLS: phase(check.StatusPass, "tls.valid"), HTTP: phase(check.StatusPass, "http.ok"),
		Diagnosis: "ok", Exit: 0,
	}
}

func dnsFail(code string) expect {
	return expect{
		DNS: phase(check.StatusFail, code), TCP: skipped("tcp"), TLS: skipped("tls"), HTTP: skipped("http"),
		Diagnosis: code, Exit: 2,
	}
}

func tcpWarn(code string) expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusWarn, code),
		TLS: phase(check.StatusPass, "tls.valid"), HTTP: phase(check.StatusPass, "http.ok"),
		Diagnosis: code, Exit: 1,
	}
}

func tcpFail(code string) expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusFail, code),
		TLS: skipped("tls"), HTTP: skipped("http"),
		Diagnosis: code, Exit: 2,
	}
}

func tlsFail(code string) expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusPass, "tcp.ok"),
		TLS: phase(check.StatusFail, code), HTTP: skipped("http"),
		Diagnosis: code, Exit: 2,
	}
}

func httpFail(code string) expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusPass, "tcp.ok"),
		TLS: phase(check.StatusPass, "tls.valid"), HTTP: phase(check.StatusFail, code),
		Diagnosis: code, Exit: 2,
	}
}

func tlsWarn(code string) expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusPass, "tcp.ok"),
		TLS: phase(check.StatusWarn, code), HTTP: phase(check.StatusPass, "http.ok"),
		Diagnosis: code, Exit: 1,
	}
}

// tlsPartial is one good address and one bad one. HTTP runs over the good one.
func tlsPartial() expect { return tlsWarn("tls.partial") }

func httpWarn(code string) expect {
	return expect{
		DNS: phase(check.StatusPass, "dns.ok"), TCP: phase(check.StatusPass, "tcp.ok"),
		TLS: phase(check.StatusPass, "tls.valid"), HTTP: phase(check.StatusWarn, code),
		Diagnosis: code, Exit: 1,
	}
}
