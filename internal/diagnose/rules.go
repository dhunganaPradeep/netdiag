package diagnose

import (
	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

var ruleTable = buildRules()

func buildRules() []rule {
	var out []rule
	out = append(out, failRules("dns", phaseDNS,
		"dns.nxdomain", "dns.nodata", "dns.servfail", "dns.refused", "dns.timeout",
		"dns.network", "dns.cname_loop", "dns.cname_limit", "dns.degraded", "dns.mixed", "dns.invalid",
	)...)
	out = append(out, warnRules("dns", phaseDNS, "dns.partial")...)
	out = append(out, unclassified("dns", phaseDNS)...)

	out = append(out, failRules("tcp", phaseTCP,
		"tcp.timeout", "tcp.refused", "tcp.network_unreachable", "tcp.host_unreachable",
		"tcp.no_response", "tcp.other", "tcp.both", "tcp.no_address", "tcp.no_local_ipv6", "tcp.failed",
	)...)
	out = append(out, warnRules("tcp", phaseTCP,
		"tcp.v4_timeout", "tcp.v6_timeout",
		"tcp.v4_refused", "tcp.v6_refused",
		"tcp.v4_network_unreachable", "tcp.v6_network_unreachable",
		"tcp.v4_host_unreachable", "tcp.v6_host_unreachable",
		"tcp.v4_no_response", "tcp.v6_no_response",
		"tcp.v4_other", "tcp.v6_other", "tcp.partial",
	)...)
	out = append(out, unclassified("tcp", phaseTCP)...)

	out = append(out, failRules("tls", phaseTLS,
		"tls.expired", "tls.not_yet_valid", "tls.hostname_mismatch", "tls.self_signed",
		"tls.untrusted", "tls.incomplete_chain", "tls.no_trust_store", "tls.plain_http",
		"tls.protocol_version", "tls.no_shared_cipher", "tls.alert", "tls.closed",
		"tls.timeout", "tls.no_certificate", "tls.other", "tls.failed",
	)...)
	out = append(out, warnRules("tls", phaseTLS, "tls.expiring", "tls.legacy_protocol", "tls.partial")...)
	out = append(out, rule{
		code:  "tls.insecure",
		phase: phaseTLS,
		match: func(f Facts) bool {
			return f.TLS.Present && f.TLS.Insecure && f.TLS.Status == check.StatusWarn && f.TLS.Code != tlsdiag.CodePartial
		},
		text: func(f Facts) string { return sentence("tls.insecure", f) },
		next: func(f Facts) []string { return steps("tls.insecure", f) },
	})
	out = append(out, unclassified("tls", phaseTLS)...)

	out = append(out, failRules("http", phaseHTTP,
		"http.timeout", "http.refused", "http.redirect_loop", "http.hop_limit",
		"http.tls", "http.dns", "http.failed",
	)...)
	out = append(out, warnRules("http", phaseHTTP,
		"http.status_401", "http.status_403", "http.status_404", "http.status_429",
		"http.status_500", "http.status_502", "http.status_503", "http.status_504",
		"http.status_4xx", "http.status_5xx", "http.status_3xx", "http.status_other",
		"http.downgrade", "http.insecure",
	)...)
	out = append(out, rule{
		code:  "http.downgrade",
		phase: phaseHTTP,
		extra: true,
		match: func(f Facts) bool {
			return f.HTTP.Downgrade && f.HTTP.Code != "http.downgrade" && warned(f.HTTP.Status)
		},
		text: func(f Facts) string { return sentence("http.downgrade", f) },
		next: func(f Facts) []string { return steps("http.downgrade", f) },
	})
	out = append(out, rule{
		code:  "http.insecure",
		phase: phaseHTTP,
		extra: true,
		match: func(f Facts) bool {
			return f.HTTP.Insecure && f.HTTP.Code != "http.insecure" && warned(f.HTTP.Status)
		},
		text: func(f Facts) string { return sentence("http.insecure", f) },
		next: func(f Facts) []string { return steps("http.insecure", f) },
	})
	out = append(out, unclassified("http", phaseHTTP)...)
	return out
}

func failRules(name string, phase int, codes ...string) []rule {
	return codeRules(name, phase, true, codes...)
}

func warnRules(name string, phase int, codes ...string) []rule {
	return codeRules(name, phase, false, codes...)
}

func codeRules(_ string, phase int, fail bool, codes ...string) []rule {
	out := make([]rule, 0, len(codes))
	for _, code := range codes {
		out = append(out, rule{
			code:  code,
			phase: phase,
			fail:  fail,
			match: func(f Facts) bool { return caused(f, phase, code, fail) },
			text:  func(f Facts) string { return sentence(code, f) },
			next:  func(f Facts) []string { return steps(code, f) },
		})
	}
	return out
}

func unclassified(name string, phase int) []rule {
	code := name + ".unclassified"
	return []rule{{
		code:  code,
		phase: phase,
		fail:  true,
		match: func(f Facts) bool {
			got, status, ok := f.lookup(phase)
			return ok && got == code && status == check.StatusFail
		},
		text: func(f Facts) string { return sentence(code, f) },
		next: func(f Facts) []string { return steps(code, f) },
	}, {
		code:  code,
		phase: phase,
		match: func(f Facts) bool {
			got, status, ok := f.lookup(phase)
			return ok && got == code && status == check.StatusWarn
		},
		text: func(f Facts) string { return sentence(code, f) },
		next: func(f Facts) []string { return steps(code, f) },
	}}
}

func warned(status check.Status) bool {
	return status == check.StatusWarn || status == check.StatusFail
}
