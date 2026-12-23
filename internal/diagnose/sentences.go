package diagnose

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

const nextLogs = "check upstream application and server logs."

func sentence(code string, f Facts) string {
	switch code {
	case "dns.nxdomain":
		return "From this host, the name does not exist (NXDOMAIN)."
	case "dns.nodata":
		return "From this host, the name exists and has no A or AAAA records (NODATA)."
	case "dns.servfail":
		return "From this host, the resolver returned SERVFAIL."
	case "dns.refused":
		return "From this host, the resolver refused the query."
	case "dns.timeout":
		return "From this host, the DNS lookup timed out. The name may still exist."
	case "dns.network":
		return "From this host, the network path to the resolver failed."
	case "dns.cname_loop":
		return "From this host, the CNAME chain loops."
	case "dns.cname_limit":
		return "From this host, the CNAME chain is longer than 8."
	case "dns.degraded":
		return "From this host, the system resolver could not tell NXDOMAIN from NODATA."
	case "dns.mixed":
		return mixedDNS(f)
	case "dns.partial":
		return partialDNS(f)
	case "dns.invalid":
		return "From this host, the target host is not a name that can be queried."
	case "dns.unclassified":
		return "From this host, the DNS phase failed without an outcome code."
	case "tcp.timeout":
		return "From this host, the connection timed out over every address that was dialed."
	case "tcp.refused":
		return "From this host, the connection was refused over every address that was dialed."
	case "tcp.network_unreachable":
		return "From this host, there is no route to the network over every address that was dialed."
	case "tcp.host_unreachable":
		return "From this host, there is no route to the host over every address that was dialed."
	case "tcp.no_response":
		return "From this host, the dial was still running when the grace window ended."
	case "tcp.other":
		return "From this host, the dial failed over every address that was dialed."
	case "tcp.both":
		return "From this host, no address completed a TCP handshake, and they did not all fail the same way."
	case "tcp.no_address":
		switch f.TCP.OnlyFamily {
		case tcp.FamilyV4:
			return "From this host, the name has no IPv4 address, and --ipv4 was set."
		case tcp.FamilyV6:
			return "From this host, the name has no IPv6 address, and --ipv6 was set."
		}
		return "From this host, there was no address to dial."
	case "tcp.partial":
		return partial(f.TCP.Failed, f.TCP.Dialed, "did not complete a TCP handshake", tcpProblem)
	case "tcp.no_local_ipv6":
		return "From this host, IPv6 was not tried because this host has no IPv6 route. The limitation is this machine, not the server."
	case "tcp.failed":
		return "From this host, TCP could not dial."
	case "tcp.unclassified":
		return "From this host, the TCP phase failed without an outcome code."
	case "tls.expired":
		return "From this host, the certificate is expired." + clockClause(f)
	case "tls.not_yet_valid":
		return "From this host, the certificate is not yet valid." + clockClause(f)
	case "tls.hostname_mismatch":
		return "From this host, the certificate is not valid for this name." + namesClause(f.TLS.Names)
	case "tls.self_signed":
		return "From this host, the server presented a self-signed certificate."
	case "tls.untrusted":
		return "From this host, the certificate does not chain to a trusted root."
	case "tls.incomplete_chain":
		return "From this host, the server sent an incomplete certificate chain."
	case "tls.no_trust_store":
		return "From this host, there is no trust store to verify the certificate."
	case "tls.plain_http":
		return "From this host, the peer spoke plain HTTP on a TLS port."
	case "tls.protocol_version":
		return "From this host, the peers could not agree on a TLS version."
	case "tls.no_shared_cipher":
		return "From this host, the peers have no shared cipher suite."
	case "tls.alert":
		return "From this host, the server aborted the handshake with a TLS alert."
	case "tls.closed":
		return "From this host, the peer closed the connection during the TLS handshake."
	case "tls.timeout":
		return "From this host, the TLS handshake timed out."
	case "tls.no_certificate":
		return "From this host, the server sent no certificate."
	case "tls.other":
		return "From this host, the TLS handshake or certificate check failed."
	case "tls.expiring":
		return "From this host, " + expiryClause(f) + "."
	case "tls.legacy_protocol":
		return "From this host, the server negotiated " + legacyVersion(f) + "."
	case "tls.insecure":
		return insecureTLS(f)
	case "tls.partial":
		return partial(f.TLS.Worse, f.TLS.Checked, "did worse than the others in TLS", tlsProblem)
	case "tls.failed":
		return "From this host, TLS did not start."
	case "tls.unclassified":
		return "From this host, the TLS phase failed without an outcome code."
	case "http.status_401":
		return httpSentence(f, "the server refused the caller (401).")
	case "http.status_403":
		return httpSentence(f, "the server refused the caller (403).")
	case "http.status_404":
		return httpSentence(f, "the path was not found.")
	case "http.status_429":
		return httpSentence(f, rateClause(f))
	case "http.status_500":
		return httpSentence(f, "the application returned an error.")
	case "http.status_502":
		return httpSentence(f, "a gateway or the upstream failed (502).")
	case "http.status_503":
		return httpSentence(f, "the endpoint returned a server error.")
	case "http.status_504":
		return httpSentence(f, "a gateway or the upstream failed (504).")
	case "http.status_4xx":
		return httpSentence(f, "the server returned a client error.")
	case "http.status_5xx":
		return httpSentence(f, "the endpoint returned a server error.")
	case "http.status_3xx":
		return httpSentence(f, "the server returned a redirect and --no-follow stopped there.")
	case "http.status_other":
		return httpSentence(f, "the server returned an unexpected status.")
	case "http.downgrade":
		return "From this host, a redirect left HTTPS for cleartext HTTP."
	case "http.insecure":
		return "From this host, a later hop's certificate failed verification and --insecure kept the request going."
	case "http.timeout":
		return "From this host, no response headers arrived before the deadline."
	case "http.refused":
		return "From this host, a later connection was refused."
	case "http.redirect_loop":
		return "From this host, the redirects repeat."
	case "http.hop_limit":
		return "From this host, the redirect chain exceeded the hop limit."
	case "http.tls":
		return "From this host, a redirect target failed TLS."
	case "http.dns":
		return "From this host, a redirect target was not resolved."
	case "http.failed":
		return "From this host, the HTTP request failed."
	case "http.unclassified":
		return "From this host, the HTTP phase finished without an outcome code."
	default:
		if strings.HasPrefix(code, "tcp.v4_") || strings.HasPrefix(code, "tcp.v6_") {
			return familyTCP(code)
		}
		return "From this host, a phase reported " + code + "."
	}
}

func steps(code string, f Facts) []string {
	switch code {
	case "dns.nxdomain":
		return []string{"Check the spelling and which resolver answered. This tool queries the host as written and does not apply a search domain."}
	case "dns.nodata":
		return []string{"Check the record type at the authoritative DNS. A CNAME to a name with no address is still NODATA."}
	case "dns.servfail":
		return []string{"Check the resolver logs. Retry with --dns-server pointed at another resolver."}
	case "dns.refused":
		return []string{"Check resolver policy, or retry with --dns-server pointed at another resolver."}
	case "dns.timeout":
		return []string{"Check reachability of the resolver and --timeout. Do not treat this as NXDOMAIN."}
	case "dns.network":
		return []string{"Check the resolver address and local routing. --dns-server takes an IP, not a hostname."}
	case "dns.cname_loop", "dns.cname_limit":
		return []string{"Check the CNAME chain. This is a DNS data bug, not a connectivity timeout."}
	case "dns.degraded":
		return []string{"Run again with --dns-server set to an IP so the stub resolver can classify the answer."}
	case "dns.mixed", "dns.partial":
		return []string{"Read the DNS queries. AAAA failing while A works is often a firewall dropping IPv6 DNS."}
	case "dns.invalid":
		return []string{"Check the URL host."}
	case "tcp.timeout":
		return []string{"Check the address, the route, and firewalls that drop packets. A timeout is not a closed port."}
	case "tcp.refused":
		return []string{"Check the process listening on that port and any firewall that rejects rather than drops."}
	case "tcp.network_unreachable", "tcp.host_unreachable":
		return []string{"Check local routes and the upstream that should carry that prefix."}
	case "tcp.no_response":
		return []string{"The grace window ended before the other family answered. It does not prove that family is down."}
	case "tcp.both":
		return []string{"Start with a refusal or an unreachable result. A timeout is the least specific."}
	case "tcp.no_address":
		return []string{"Check that DNS returned an address, or that the IP literal is usable."}
	case "tcp.partial":
		return []string{"Check the machine behind each address listed. Clients sent there fail while others work.", "Take a dead address out of DNS or the load balancer until it answers."}
	case "tcp.no_local_ipv6":
		return []string{"Check IPv6 on this machine. The server was not contacted."}
	case "tcp.failed", "tcp.other", "tcp.unclassified":
		return []string{"Read the TCP row."}
	case "tls.expired", "tls.not_yet_valid":
		return []string{clockNext(f)}
	case "tls.hostname_mismatch":
		return []string{"Check the name in the URL against the names on the certificate."}
	case "tls.self_signed":
		return []string{"Trust it with --cacert only when that is intentional."}
	case "tls.untrusted":
		return []string{"Check the issuer. A TLS-intercepting proxy or a private CA needs its root in the trust store or in --cacert."}
	case "tls.incomplete_chain":
		return []string{"Ask the server to send the intermediate. This tool does not fetch it from AIA."}
	case "tls.no_trust_store":
		return []string{"Install the system roots, or pass --cacert."}
	case "tls.plain_http":
		return []string{"Check the port. A cleartext HTTP server on 443 looks like this."}
	case "tls.protocol_version":
		return []string{"Check the server's minimum version. TLS 1.0 and 1.1 can still complete and are a warning, not this failure."}
	case "tls.no_shared_cipher":
		return []string{"Check the server's cipher configuration."}
	case "tls.alert":
		return []string{"Read the TLS row for the alert. Internal error and unrecognized name are server-side."}
	case "tls.closed":
		return []string{"Check for a middlebox, a server that crashed mid-handshake, or a firewall that drops the session after the ClientHello."}
	case "tls.timeout":
		return []string{"Check the path and --timeout. A timeout is not a certificate error."}
	case "tls.no_certificate":
		return []string{"Check the TLS listener on that port."}
	case "tls.expiring":
		return []string{"Renew the certificate. The connection can still succeed."}
	case "tls.legacy_protocol":
		return []string{"Ask why the server does not offer TLS 1.2 or 1.3."}
	case "tls.partial":
		return []string{"Check the certificate and TLS configuration on each address listed. A deploy or renewal may have missed it."}
	case "tls.insecure":
		return []string{"Treat this run as incomplete for trust and hostname. Run again without --insecure once the certificate is fixed."}
	case "tls.other", "tls.failed", "tls.unclassified":
		return []string{"Read the TLS row."}
	case "http.status_401":
		return []string{"Check the Authorization header passed with -H and the application's auth rules. This tool does not keep cookies."}
	case "http.status_403":
		return []string{"Check the application's access rules."}
	case "http.status_404":
		return []string{"Check the path in the URL."}
	case "http.status_429":
		return []string{"Check the client's request rate and the server's limit."}
	case "http.status_500", "http.status_503", "http.status_5xx":
		return nextServer(f)
	case "http.status_502", "http.status_504":
		return []string{"Check the proxy or upstream."}
	case "http.status_4xx", "http.status_other":
		return []string{"Check the status and the request."}
	case "http.status_3xx":
		return []string{"Run again without --no-follow if the next hop is what you need."}
	case "http.downgrade":
		return []string{"Check why the server sends clients to http://. Treat anything after that hop as exposed."}
	case "http.insecure":
		return []string{"Check the certificate on that hop. This run did not establish trust for it."}
	case "http.timeout":
		return []string{"Check the path, the server, and --timeout."}
	case "http.refused":
		return []string{"Check the port on the redirect target. A refusal of the original target is a TCP row, and HTTP is then skipped."}
	case "http.redirect_loop":
		return []string{"Read the hop list. This tool does not keep cookies, so a login redirect can look like a loop."}
	case "http.hop_limit":
		return []string{"Read the hop list and the --max-redirects value. --max-redirects 0 follows nothing, which is different from --no-follow."}
	case "http.tls":
		return []string{"Check that host's certificate, name, and trust store."}
	case "http.dns":
		return []string{"Check the name in the redirect and the resolver."}
	case "http.failed", "http.unclassified":
		return []string{"Read the HTTP row."}
	default:
		if strings.HasPrefix(code, "tcp.v6_") {
			return []string{"Check the IPv6 route and firewall. The service answered on IPv4 from this host."}
		}
		if strings.HasPrefix(code, "tcp.v4_") {
			return []string{"Check the IPv4 route and firewall. The service answered on IPv6 from this host."}
		}
		return []string{"Read the phase row for " + code + "."}
	}
}

func nextServer(f Facts) []string {
	steps := []string{nextLogs}
	if f.HTTP.RetryAfter {
		steps = append(steps, "Wait before retrying; the server sent Retry-After.")
	}
	return steps
}

func httpSentence(f Facts, clause string) string {
	var parts []string
	if f.DNS.Status == check.StatusPass {
		parts = append(parts, "DNS")
	}
	if f.TCP.Status == check.StatusPass {
		parts = append(parts, "TCP")
	}
	if f.TLS.Status == check.StatusPass {
		parts = append(parts, "TLS")
	}
	if len(parts) == 0 {
		return "From this host, " + clause
	}
	return "From this host, " + joinAnd(parts) + " succeeded. " + upperFirst(clause)
}

func partialDNS(f Facts) string {
	side, class, rcode := "AAAA", f.DNS.AAAAClass, f.DNS.AAAARCode
	if f.DNS.AClass != dns.ClassOK && f.DNS.AAAAClass == dns.ClassOK {
		side, class, rcode = "A", f.DNS.AClass, f.DNS.ARCode
	}
	if class == "" {
		return "From this host, one address family failed DNS and the other returned records."
	}
	return "From this host, the " + side + " lookup " + dnsProblem(class, rcode) + ". The other family returned records."
}

func mixedDNS(f Facts) string {
	if f.DNS.AClass == "" && f.DNS.AAAAClass == "" {
		return "From this host, the A and AAAA lookups failed in different ways."
	}
	return "From this host, the A lookup " + dnsProblem(f.DNS.AClass, f.DNS.ARCode) + " and the AAAA lookup " + dnsProblem(f.DNS.AAAAClass, f.DNS.AAAARCode) + "."
}

func dnsProblem(class, rcode string) string {
	switch class {
	case dns.ClassTimeout:
		return "timed out"
	case dns.ClassNetwork:
		return "hit a network error"
	case dns.ClassServfail:
		if rcode == "REFUSED" {
			return "was REFUSED"
		}
		return "returned SERVFAIL"
	case dns.ClassNXDOMAIN:
		return "returned NXDOMAIN"
	case dns.ClassNodata:
		return "returned NODATA"
	case dns.ClassCNAMELoop:
		return "hit a CNAME loop"
	case dns.ClassCNAMELimit:
		return "followed a CNAME chain that is too long"
	case dns.ClassDegradedNotFound:
		return "was not found and the classification was degraded"
	default:
		return "failed"
	}
}

// maxNamed is how many addresses a sentence lists before it counts the rest.
const maxNamed = 3

func partial(bad []BadAddress, total int, what string, problem func(string) string) string {
	var parts []string
	for _, b := range bad {
		if len(parts) == maxNamed {
			break
		}
		if b.IP != "" {
			parts = append(parts, b.IP+" ("+problem(b.Class)+")")
		}
	}
	if len(parts) == 0 {
		return "From this host, some addresses " + what + "."
	}
	list := strings.Join(parts, ", ")
	if more := len(bad) - len(parts); more > 0 {
		list += fmt.Sprintf(", and %d more", more)
	}
	return fmt.Sprintf("From this host, %d of %d addresses %s: %s.", len(bad), total, what, list)
}

func tcpProblem(outcome string) string {
	switch outcome {
	case tcp.OutcomeTimeout:
		return "timed out"
	case tcp.OutcomeRefused:
		return "refused"
	case tcp.OutcomeNetworkUnreachable, tcp.OutcomeHostUnreachable:
		return "no route"
	case tcp.OutcomeNoResponse:
		return "no response in the grace window"
	default:
		return "dial failed"
	}
}

func tlsProblem(class string) string {
	switch class {
	case tlsdiag.ClassExpired:
		return "certificate expired"
	case tlsdiag.ClassExpiring:
		return "certificate expires soon"
	case tlsdiag.ClassNotYetValid:
		return "certificate not yet valid"
	case tlsdiag.ClassHostname:
		return "certificate is for another name"
	case tlsdiag.ClassSelfSigned:
		return "self-signed certificate"
	case tlsdiag.ClassUntrusted:
		return "untrusted certificate"
	case tlsdiag.ClassIncomplete:
		return "incomplete certificate chain"
	case tlsdiag.ClassLegacy:
		return "legacy TLS version"
	case tlsdiag.ClassPlainHTTP:
		return "plain HTTP on the TLS port"
	case tlsdiag.ClassTimeout:
		return "handshake timed out"
	case tlsdiag.ClassClosed:
		return "connection closed"
	default:
		return "handshake failed"
	}
}

func familyTCP(code string) string {
	fam := "IPv4"
	rest := strings.TrimPrefix(code, "tcp.v4_")
	if strings.HasPrefix(code, "tcp.v6_") {
		fam = "IPv6"
		rest = strings.TrimPrefix(code, "tcp.v6_")
	}
	other := "IPv6"
	if fam == "IPv6" {
		other = "IPv4"
	}
	var problem string
	switch rest {
	case "timeout":
		problem = "timed out"
	case "refused":
		problem = "refused the connection"
	case "network_unreachable":
		problem = "was not reachable (no route to the network)"
	case "host_unreachable":
		problem = "was not reachable (no route to the host)"
	case "no_response":
		problem = "did not answer within the grace window"
	default:
		problem = "failed to connect"
	}
	text := "From this host, " + fam + " " + problem + " and " + other + " connected."
	if rest == "no_response" {
		text += " The full timeout was not used."
	}
	return text
}

func expiryClause(f Facts) string {
	s := "the certificate expires within 30 days"
	if f.TLS.Days != nil {
		n := *f.TLS.Days
		unit := "days"
		if n == 1 {
			unit = "day"
		}
		s = fmt.Sprintf("the certificate expires in %d %s", n, unit)
	}
	if f.TLS.Protocol == "TLS 1.0" || f.TLS.Protocol == "TLS 1.1" {
		s += " and the server negotiated " + f.TLS.Protocol
	}
	return s
}

func legacyVersion(f Facts) string {
	if f.TLS.Protocol == "" {
		return "a legacy protocol"
	}
	return f.TLS.Protocol
}

func insecureTLS(f Facts) string {
	text := "From this host, certificate verification was not enforced (--insecure). Without that flag, " + tlsClassPhrase(f.TLS.Class) + "."
	if f.TLS.Class == "expired" || f.TLS.Class == "not_yet_valid" {
		text += clockClause(f)
	}
	return text
}

func tlsClassPhrase(class string) string {
	switch class {
	case "expired":
		return "the certificate is expired"
	case "not_yet_valid":
		return "the certificate is not yet valid"
	case "hostname_mismatch":
		return "the certificate name does not match"
	case "self_signed":
		return "the certificate is self-signed"
	case "untrusted":
		return "the certificate is not trusted"
	case "incomplete_chain":
		return "the certificate chain is incomplete"
	case "no_trust_store":
		return "there is no trust store"
	case "plain_http":
		return "the peer spoke plain HTTP"
	default:
		return "certificate verification would fail"
	}
}

func namesClause(names []string) string {
	if len(names) == 0 {
		return " The certificate has no DNS or IP subject alternative names."
	}
	return " It names " + strings.Join(names, ", ") + "."
}

func clockClause(f Facts) string {
	if !f.HTTP.DateKnown {
		return " Check the clock on this machine."
	}
	if !f.HTTP.DateSkewed {
		return " The server Date header matches this clock, so check the certificate dates."
	}
	return " " + skewSentence(f.HTTP.Skew) + "."
}

func clockNext(f Facts) string {
	if !f.HTTP.DateKnown {
		return "Compare the certificate dates with the clock on this machine."
	}
	if f.HTTP.DateSkewed {
		return "Correct the clock on this machine, then run the check again."
	}
	return "Renew or replace the certificate. This clock matches the server Date header."
}

func skewSentence(skew time.Duration) string {
	dir := "ahead of"
	if skew < 0 {
		dir = "behind"
		skew = -skew
	}
	return "The local clock is " + dir + " the server by " + formatSpan(skew)
}

func rateClause(f Facts) string {
	if f.HTTP.RetryAfter {
		return "the server asked the client to slow down. It sent Retry-After."
	}
	return "the server asked the client to slow down."
}

func observations(f Facts) []Finding {
	var out []Finding
	if slow(f.DNS.Status, f.DNS.Duration, SlowDNS) {
		out = append(out, Finding{
			Code: ObsSlowDNS,
			Text: "DNS took " + formatSpan(f.DNS.Duration) + ", over the " + formatSpan(SlowDNS) + " DNS threshold.",
		})
	}
	if rtt, ok := connectRTT(f); ok {
		if noted(f.TLS.Status) && aboveRTT(f.TLS.Duration, rtt, HandshakeFloor, HandshakeMultiple) {
			out = append(out, Finding{Code: ObsSlowTLS, Text: handshakeSentence(f.TLS.Duration, rtt)})
		}
		if noted(f.HTTP.Status) {
			proc := serverProcessing(f.HTTP.TTFB, rtt)
			if aboveRTT(proc, rtt, ProcessingFloor, ProcessingMultiple) {
				out = append(out, Finding{Code: ObsSlowProcessing, Text: processingSentence(proc, f.HTTP.TTFB, rtt)})
			}
		}
	}
	if len(f.HTTP.Proxy) > 0 {
		out = append(out, Finding{Code: ObsProxy, Text: proxySentence(f.HTTP.Proxy)})
	}
	if f.HTTP.DateSkewed && !clockInTLS(f) {
		out = append(out, Finding{Code: ObsDateSkew, Text: skewSentence(f.HTTP.Skew) + "."})
	}
	if f.TCP.NoLocalIPv6 {
		out = append(out, Finding{
			Code: ObsNoLocalIPv6,
			Text: "This host has no IPv6 route, so IPv6 addresses were not tried.",
		})
	}
	if f.TLS.Certs > 1 {
		out = append(out, Finding{
			Code: ObsCertDiffers,
			Text: fmt.Sprintf("%d addresses presented %d different certificates.", f.TLS.Checked, f.TLS.Certs),
		})
	}
	return out
}

// connectRTT is the winning TCP dial. Later phases are judged against it.
// A missing, failed, or zero dial is not an estimate.
func connectRTT(f Facts) (time.Duration, bool) {
	if !f.TCP.Present || !noted(f.TCP.Status) || f.TCP.Duration <= 0 {
		return 0, false
	}
	return f.TCP.Duration, true
}

func serverProcessing(ttfb, rtt time.Duration) time.Duration {
	if ttfb <= rtt {
		return 0
	}
	return ttfb - rtt
}

func aboveRTT(d, rtt, floor time.Duration, multiple int) bool {
	limit, _ := rttLimit(rtt, floor, multiple)
	return d > limit
}

func rttLimit(rtt, floor time.Duration, multiple int) (limit, scaled time.Duration) {
	scaled = time.Duration(multiple) * rtt
	limit = scaled
	if limit < floor {
		limit = floor
	}
	return limit, scaled
}

func handshakeSentence(d, rtt time.Duration) string {
	_, scaled := rttLimit(rtt, HandshakeFloor, HandshakeMultiple)
	took := "The TLS handshake took " + formatSpan(d)
	if scaled < HandshakeFloor {
		return took + ", over the " + formatSpan(HandshakeFloor) + " handshake floor (" +
			fmt.Sprintf("%d", HandshakeMultiple) + "x the " + formatSpan(rtt) + " connect time is " + formatSpan(scaled) + ")."
	}
	return took + ", over " + fmt.Sprintf("%d", HandshakeMultiple) + "x the " + formatSpan(rtt) +
		" connect time (floor " + formatSpan(HandshakeFloor) + ")."
}

func processingSentence(proc, ttfb, rtt time.Duration) string {
	_, scaled := rttLimit(rtt, ProcessingFloor, ProcessingMultiple)
	base := "Server processing took " + formatSpan(proc) + " (first byte " + formatSpan(ttfb) +
		" minus the " + formatSpan(rtt) + " connect)"
	if scaled < ProcessingFloor {
		return base + ", over the " + formatSpan(ProcessingFloor) + " processing floor (" +
			fmt.Sprintf("%d", ProcessingMultiple) + "x that connect is " + formatSpan(scaled) + ")."
	}
	return base + ", over " + fmt.Sprintf("%d", ProcessingMultiple) + "x that connect (floor " +
		formatSpan(ProcessingFloor) + ")."
}

func noted(status check.Status) bool {
	return status == check.StatusPass || status == check.StatusWarn
}

func clockInTLS(f Facts) bool {
	if f.TLS.Status != check.StatusFail && f.TLS.Status != check.StatusWarn {
		return false
	}
	return f.TLS.Class == "expired" || f.TLS.Class == "not_yet_valid" ||
		f.TLS.Code == "tls.expired" || f.TLS.Code == "tls.not_yet_valid"
}

func slow(status check.Status, d, limit time.Duration) bool {
	if status != check.StatusPass && status != check.StatusWarn {
		return false
	}
	return d > limit
}

func proxySentence(names []string) string {
	if len(names) == 1 {
		return names[0] + " is set. netdiag connected directly; the customer's client may use a proxy."
	}
	return joinAnd(names) + " are set. netdiag connected directly; the customer's client may use a proxy."
}

func formatSpan(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	if d < time.Second {
		if d < time.Millisecond {
			return fmt.Sprintf("%dus", d.Microseconds())
		}
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", d/time.Second)
	}
	if d < time.Hour {
		m := d / time.Minute
		s := (d % time.Minute) / time.Second
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := d / time.Hour
	m := (d % time.Hour) / time.Minute
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%dm", h, m)
}

func joinAnd(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	case 2:
		return parts[0] + " and " + parts[1]
	default:
		return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
	}
}

func upperFirst(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && size == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[size:]
}
