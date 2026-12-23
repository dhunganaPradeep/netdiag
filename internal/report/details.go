package report

import (
	"fmt"
	"strings"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

func writeDetails(lw *lineWriter, res check.Result) {
	switch d := res.Details.(type) {
	case dns.Details:
		writeDNS(lw, d)
	case tcp.Details:
		writeTCP(lw, d)
	case tlsdiag.Details:
		writeTLS(lw, d)
	case httpdiag.Details:
		writeHTTP(lw, d)
	}
	if res.Err != nil {
		lw.f("    error: %s\n", clean(res.Err.Error()))
	}
}

func writeDNS(lw *lineWriter, d dns.Details) {
	if d.Reason != "" {
		lw.f("    reason: %s\n", clean(d.Reason))
	}
	if d.QueriedName != "" {
		lw.f("    queried: %s\n", clean(d.QueriedName))
	}
	if d.Resolver != "" {
		lw.f("    resolver: %s\n", clean(d.Resolver))
	}
	writeAddrs(lw, "A", d.Addresses.V4)
	writeAddrs(lw, "AAAA", d.Addresses.V6)
	for _, name := range d.CNAMEChain {
		lw.f("    cname: %s\n", clean(name))
	}
	for _, q := range d.Queries {
		lw.f("    query: %s\n", clean(queryLine(q)))
	}
	if d.Note != "" {
		lw.f("    note: %s\n", clean(d.Note))
	}
}

func writeAddrs(lw *lineWriter, family string, addrs []dns.Address) {
	if len(addrs) == 0 {
		return
	}
	parts := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		if addr.TTL == nil {
			parts = append(parts, clean(addr.IP))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s ttl=%d", clean(addr.IP), *addr.TTL))
	}
	lw.f("    %s: %s\n", family, strings.Join(parts, ", "))
}

func queryLine(q dns.Query) string {
	parts := []string{q.Type, q.Class}
	if q.RCode != "" {
		parts = append(parts, q.RCode)
	}
	parts = append(parts, fmt.Sprintf("%dms", q.Duration.Milliseconds()))
	if q.Resolver != "" {
		parts = append(parts, "via "+q.Resolver)
	}
	if q.Error != "" {
		parts = append(parts, q.Error)
	}
	return strings.Join(parts, " ")
}

func writeTCP(lw *lineWriter, d tcp.Details) {
	if d.Reason != "" {
		lw.f("    reason: %s\n", clean(d.Reason))
	}
	if d.Port != "" {
		lw.f("    port: %s\n", clean(d.Port))
	}
	if d.Winner != "" {
		lw.f("    winner: %s\n", clean(strings.TrimSpace(d.Winner+" "+d.WinnerAddress)))
	}
	if d.Grace > 0 {
		lw.f("    grace: %dms\n", d.Grace.Milliseconds())
	}
	for _, attempt := range d.Attempts {
		lw.f("    %s %s %s %dms%s\n", clean(attempt.Family), clean(attempt.Address), clean(attempt.Outcome), attempt.Duration.Milliseconds(), errSuffix(attempt.Error))
	}
	if len(d.NotTried) > 0 {
		lw.f("    ipv6 not tried: %s\n", clean(strings.Join(d.NotTried, ", ")))
	}
}

func errSuffix(msg string) string {
	if msg == "" {
		return ""
	}
	return " " + clean(msg)
}

func writeTLS(lw *lineWriter, d tlsdiag.Details) {
	if d.Reason != "" {
		lw.f("    reason: %s\n", clean(d.Reason))
	}
	if d.Protocol != "" {
		lw.f("    protocol: %s\n", clean(d.Protocol))
	}
	if d.Cipher != "" {
		lw.f("    cipher: %s\n", clean(d.Cipher))
	}
	if d.ALPN != "" {
		lw.f("    alpn: %s\n", clean(d.ALPN))
	}
	if d.Class != "" {
		lw.f("    class: %s\n", clean(d.Class))
	}
	for _, a := range d.Addresses {
		lw.f("    %s\n", clean(tlsAddressLine(a)))
	}
	for _, cert := range d.Certificates {
		lw.f("    certificate: %s\n", clean(certLine(cert)))
	}
}

func tlsAddressLine(a tlsdiag.AddressResult) string {
	line := fmt.Sprintf("%s %s %s %dms", a.Address, a.Status, a.Class, a.Duration.Milliseconds())
	if a.FingerprintSHA256 != "" {
		line += " sha256=" + a.FingerprintSHA256
	}
	return line
}

func certLine(c tlsdiag.Cert) string {
	parts := make([]string, 0, 6)
	if c.Subject != "" {
		parts = append(parts, "subject="+c.Subject)
	}
	if c.Issuer != "" {
		parts = append(parts, "issuer="+c.Issuer)
	}
	if c.NotBefore != "" {
		parts = append(parts, "not_before="+c.NotBefore)
	}
	if c.NotAfter != "" {
		parts = append(parts, "not_after="+c.NotAfter)
	}
	if c.FingerprintSHA256 != "" {
		parts = append(parts, "sha256="+c.FingerprintSHA256)
	}
	if len(c.SANs) > 0 {
		parts = append(parts, "sans="+strings.Join(c.SANs, ","))
	}
	return strings.Join(parts, " ")
}

func writeHTTP(lw *lineWriter, d httpdiag.Details) {
	if d.Reason != "" {
		lw.f("    reason: %s\n", clean(d.Reason))
	}
	if d.Method != "" {
		lw.f("    method: %s\n", clean(d.Method))
	}
	if d.Protocol != "" {
		lw.f("    protocol: %s\n", clean(d.Protocol))
	}
	if d.StatusCode != 0 {
		lw.f("    status: %d\n", d.StatusCode)
	}
	if d.TTFB != 0 {
		lw.f("    ttfb: %dms\n", d.TTFB.Milliseconds())
	}
	if d.Downgrade {
		lw.f("    downgrade: https to http\n")
	}
	for i, hop := range d.Hops {
		lw.f("    %s\n", clean(hopLine(i+1, hop)))
		if hop.TLSNote != "" {
			lw.f("    tls: %s\n", clean(hop.TLSNote))
		}
	}
	for _, hdr := range d.Headers {
		lw.f("    header: %s: %s\n", clean(hdr.Name), clean(hdr.Value))
	}
	if d.Date != nil {
		skew := "ok"
		if d.Date.Skewed {
			skew = "skewed"
		}
		lw.f("    date: %s %s %dms\n", clean(d.Date.Date), skew, d.Date.Skew.Milliseconds())
	}
	if d.ProxyNote != "" {
		lw.f("    note: %s\n", clean(d.ProxyNote))
	}
}

func hopLine(n int, hop redirect.Hop) string {
	reuse := "new"
	if hop.Reused {
		reuse = "reused"
	}
	return fmt.Sprintf("hop %d: %d %s dns=%dms connect=%dms tls=%dms ttfb=%dms %s",
		n, hop.Status, hop.URL, hop.DNS.Milliseconds(), hop.Connect.Milliseconds(), hop.TLS.Milliseconds(), hop.TTFB.Milliseconds(), reuse)
}
