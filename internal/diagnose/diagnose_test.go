package diagnose

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

const spec503 = "From this host, DNS, TCP and TLS succeeded. The endpoint returned a server error."
const specNext = "check upstream application and server logs."

func TestDiagnoseTable(t *testing.T) {
	t.Parallel()
	days := 20
	tests := []struct {
		name    string
		facts   Facts
		code    string
		primary string
		next    string
		second  []string
		obs     []string
	}{
		{
			name:    "all pass",
			facts:   ready(),
			code:    "ok",
			primary: "From this host, no fault was detected over any address that was checked.",
			next:    "Run netdiag from the customer's network.",
		},
		{
			name: "all pass proxy",
			facts: func() Facts {
				f := ready()
				f.HTTP.Proxy = []string{"HTTP_PROXY"}
				return f
			}(),
			code:    "ok",
			primary: "From this host, no fault was detected over any address that was checked.",
			obs:     []string{"obs.proxy"},
		},
		{
			name: "all pass date skew",
			facts: func() Facts {
				f := ready()
				f.HTTP.DateKnown = true
				f.HTTP.DateSkewed = true
				f.HTTP.Skew = 6 * time.Minute
				return f
			}(),
			code: "ok",
			obs:  []string{"obs.date_skew"},
		},
		{name: "nxdomain", facts: dnsFail("dns.nxdomain"), code: "dns.nxdomain"},
		{name: "nodata", facts: dnsFail("dns.nodata"), code: "dns.nodata"},
		{name: "servfail", facts: dnsFail("dns.servfail"), code: "dns.servfail"},
		{name: "timeout", facts: dnsFail("dns.timeout"), code: "dns.timeout"},
		{
			name: "partial",
			facts: func() Facts {
				f := ready()
				f.DNS.Status = check.StatusWarn
				f.DNS.Code = "dns.partial"
				f.DNS.AClass = dns.ClassOK
				f.DNS.AAAAClass = dns.ClassTimeout
				return f
			}(),
			code:    "dns.partial",
			primary: "From this host, the AAAA lookup timed out. The other family returned records.",
		},
		{
			name: "degraded",
			facts: func() Facts {
				f := dnsFail("dns.degraded")
				f.DNS.AClass = dns.ClassDegradedNotFound
				f.DNS.AAAAClass = dns.ClassDegradedNotFound
				return f
			}(),
			code: "dns.degraded",
		},
		{name: "tcp refused", facts: tcpFail("tcp.refused"), code: "tcp.refused"},
		{name: "tcp timeout", facts: tcpFail("tcp.timeout"), code: "tcp.timeout"},
		{name: "tcp both", facts: tcpFail("tcp.both"), code: "tcp.both"},
		{
			name: "no local ipv6",
			facts: func() Facts {
				f := tcpFail("tcp.no_local_ipv6")
				return f
			}(),
			code:    "tcp.no_local_ipv6",
			primary: "From this host, IPv6 was not tried because this host has no IPv6 route. The limitation is this machine, not the server.",
			next:    "Check IPv6 on this machine. The server was not contacted.",
		},
		{
			name: "no local ipv6 observation",
			facts: func() Facts {
				f := ready()
				f.TCP.NoLocalIPv6 = true
				return f
			}(),
			code: "ok",
			obs:  []string{ObsNoLocalIPv6},
		},
		{
			name: "no local ipv6 beside 503",
			facts: func() Facts {
				f := ready()
				f.HTTP.Status = check.StatusWarn
				f.HTTP.Code = "http.status_503"
				f.TCP.NoLocalIPv6 = true
				return f
			}(),
			code: "http.status_503",
			obs:  []string{ObsNoLocalIPv6},
		},
		{
			name: "v6 unreachable",
			facts: func() Facts {
				f := ready()
				f.TCP.Status = check.StatusWarn
				f.TCP.Code = "tcp.v6_network_unreachable"
				return f
			}(),
			code:    "tcp.v6_network_unreachable",
			primary: "From this host, IPv6 was not reachable (no route to the network) and IPv4 connected.",
		},
		{
			name: "one address refuses",
			facts: func() Facts {
				f := ready()
				f.TCP.Status = check.StatusWarn
				f.TCP.Code = "tcp.partial"
				f.TCP.Dialed = 3
				f.TCP.Failed = []BadAddress{{IP: "192.0.2.3", Class: tcp.OutcomeRefused}}
				return f
			}(),
			code:    "tcp.partial",
			primary: "From this host, 1 of 3 addresses did not complete a TCP handshake: 192.0.2.3 (refused).",
		},
		{
			name: "many addresses refuse",
			facts: func() Facts {
				f := ready()
				f.TCP.Status = check.StatusWarn
				f.TCP.Code = "tcp.partial"
				f.TCP.Dialed = 6
				for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"} {
					f.TCP.Failed = append(f.TCP.Failed, BadAddress{IP: ip, Class: tcp.OutcomeTimeout})
				}
				return f
			}(),
			code:    "tcp.partial",
			primary: "From this host, 5 of 6 addresses did not complete a TCP handshake: 192.0.2.1 (timed out), 192.0.2.2 (timed out), 192.0.2.3 (timed out), and 2 more.",
		},
		{
			name: "one address has an expired certificate",
			facts: func() Facts {
				f := ready()
				f.TLS.Status = check.StatusWarn
				f.TLS.Code = "tls.partial"
				f.TLS.Checked = 2
				f.TLS.Certs = 2
				f.TLS.Worse = []BadAddress{{IP: "2001:db8::3", Class: tlsdiag.ClassExpired}}
				return f
			}(),
			code:    "tls.partial",
			primary: "From this host, 1 of 2 addresses did worse than the others in TLS: 2001:db8::3 (certificate expired).",
			obs:     []string{ObsCertDiffers},
		},
		{
			name: "tls expired no date",
			facts: func() Facts {
				f := ready()
				f.TLS.Status = check.StatusFail
				f.TLS.Code = "tls.expired"
				f.TLS.Class = "expired"
				f.HTTP.Status = check.StatusSkip
				f.HTTP.Code = "http.skipped"
				return f
			}(),
			code:    "tls.expired",
			primary: "From this host, the certificate is expired. Check the clock on this machine.",
			next:    "Compare the certificate dates with the clock on this machine.",
		},
		{
			name: "tls expired with skew",
			facts: func() Facts {
				f := ready()
				f.TLS.Status = check.StatusFail
				f.TLS.Code = "tls.expired"
				f.TLS.Class = "expired"
				f.HTTP.DateKnown = true
				f.HTTP.DateSkewed = true
				f.HTTP.Skew = 6 * time.Minute
				return f
			}(),
			code:    "tls.expired",
			primary: "From this host, the certificate is expired. The local clock is ahead of the server by 6m.",
		},
		{
			name: "tls not yet valid no date",
			facts: func() Facts {
				f := ready()
				f.TLS.Status = check.StatusFail
				f.TLS.Code = "tls.not_yet_valid"
				f.TLS.Class = "not_yet_valid"
				f.HTTP.Status = check.StatusSkip
				f.HTTP.Code = "http.skipped"
				return f
			}(),
			code:    "tls.not_yet_valid",
			primary: "From this host, the certificate is not yet valid. Check the clock on this machine.",
		},
		{
			name: "tls not yet valid agrees",
			facts: func() Facts {
				f := ready()
				f.TLS.Status = check.StatusFail
				f.TLS.Code = "tls.not_yet_valid"
				f.TLS.Class = "not_yet_valid"
				f.HTTP.DateKnown = true
				return f
			}(),
			code:    "tls.not_yet_valid",
			primary: "From this host, the certificate is not yet valid. The server Date header matches this clock, so check the certificate dates.",
		},
		{name: "self signed", facts: tlsFail("tls.self_signed", "self_signed"), code: "tls.self_signed"},
		{
			name: "hostname",
			facts: func() Facts {
				f := tlsFail("tls.hostname_mismatch", "hostname_mismatch")
				f.TLS.Names = []string{"a.example", "b.example"}
				return f
			}(),
			code:    "tls.hostname_mismatch",
			primary: "From this host, the certificate is not valid for this name. It names a.example, b.example.",
		},
		{name: "incomplete", facts: tlsFail("tls.incomplete_chain", "incomplete_chain"), code: "tls.incomplete_chain"},
		{name: "no trust", facts: tlsFail("tls.no_trust_store", "no_trust_store"), code: "tls.no_trust_store"},
		{name: "plain http", facts: tlsFail("tls.plain_http", "plain_http"), code: "tls.plain_http"},
		{name: "legacy protocol", facts: tlsWarn("tls.legacy_protocol", "legacy_protocol", "TLS 1.0"), code: "tls.legacy_protocol", primary: "From this host, the server negotiated TLS 1.0."},
		{
			name: "expiring",
			facts: func() Facts {
				f := tlsWarn("tls.expiring", "expiring", "TLS 1.3")
				f.TLS.Days = &days
				return f
			}(),
			code:    "tls.expiring",
			primary: "From this host, the certificate expires in 20 days.",
		},
		{
			name: "insecure downgrade",
			facts: func() Facts {
				f := ready()
				f.TLS.Status = check.StatusWarn
				f.TLS.Code = "tls.expired"
				f.TLS.Class = "expired"
				f.TLS.Insecure = true
				return f
			}(),
			code:    "tls.insecure",
			primary: "From this host, certificate verification was not enforced (--insecure). Without that flag, the certificate is expired. Check the clock on this machine.",
		},
		{name: "401", facts: httpWarn("http.status_401"), code: "http.status_401"},
		{name: "403", facts: httpWarn("http.status_403"), code: "http.status_403"},
		{name: "404", facts: httpWarn("http.status_404"), code: "http.status_404", primary: "From this host, DNS, TCP and TLS succeeded. The path was not found."},
		{name: "429", facts: httpWarn("http.status_429"), code: "http.status_429"},
		{name: "502", facts: httpWarn("http.status_502"), code: "http.status_502"},
		{name: "504", facts: httpWarn("http.status_504"), code: "http.status_504"},
		{
			name:    "503",
			facts:   httpWarn("http.status_503"),
			code:    "http.status_503",
			primary: spec503,
			next:    specNext,
		},
		{
			name: "503 retry after",
			facts: func() Facts {
				f := httpWarn("http.status_503")
				f.HTTP.RetryAfter = true
				return f
			}(),
			code:    "http.status_503",
			primary: spec503,
			next:    "Wait before retrying; the server sent Retry-After.",
		},
		{name: "other 5xx", facts: httpWarn("http.status_5xx"), code: "http.status_5xx", primary: spec503},
		{name: "final 3xx", facts: httpWarn("http.status_3xx"), code: "http.status_3xx"},
		{name: "https to http", facts: httpWarn("http.downgrade"), code: "http.downgrade"},
		{name: "later hop insecure", facts: httpWarn("http.insecure"), code: "http.insecure"},
		{name: "redirect loop", facts: httpFail("http.redirect_loop"), code: "http.redirect_loop"},
		{name: "hop limit", facts: httpFail("http.hop_limit"), code: "http.hop_limit"},
		{
			name: "interrupt",
			facts: func() Facts {
				f := ready()
				f.Interrupted = true
				f.DNS.Status = check.StatusSkip
				f.DNS.Code = "dns.skipped"
				f.TCP.Status = check.StatusSkip
				f.TLS.Status = check.StatusSkip
				f.HTTP.Status = check.StatusSkip
				return f
			}(),
			code: "run.interrupted",
		},
		{
			name: "v6 timeout and 503",
			facts: func() Facts {
				f := httpWarn("http.status_503")
				f.TCP.Status = check.StatusWarn
				f.TCP.Code = "tcp.v6_timeout"
				return f
			}(),
			code:    "http.status_503",
			primary: "From this host, DNS and TLS succeeded. The endpoint returned a server error.",
			next:    specNext,
			second:  []string{"tcp.v6_timeout"},
		},
		{
			name: "slow dns stays ok",
			facts: func() Facts {
				f := ready()
				f.DNS.Duration = SlowDNS + time.Millisecond
				f.TCP.Duration = 300 * time.Millisecond
				f.TLS.Duration = 600 * time.Millisecond
				f.HTTP.TTFB = 450 * time.Millisecond
				return f
			}(),
			code: "ok",
			obs:  []string{ObsSlowDNS},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Diagnose(tt.facts)
			if got.Code != tt.code {
				t.Fatalf("code %s, want %s\n%q", got.Code, tt.code, got.Primary)
			}
			if tt.primary != "" && got.Primary != tt.primary {
				t.Fatalf("primary %q", got.Primary)
			}
			if tt.next != "" && !containsStep(got.NextSteps, tt.next) {
				t.Fatalf("next %q", got.NextSteps)
			}
			if got.Primary == "" || len(got.NextSteps) == 0 {
				t.Fatalf("empty diagnosis %#v", got)
			}
			for _, code := range tt.second {
				if !hasFinding(got.Secondary, code) {
					t.Fatalf("secondary missing %s in %#v", code, got.Secondary)
				}
			}
			for _, code := range tt.obs {
				if !hasFinding(got.Observations, code) {
					t.Fatalf("observation missing %s in %#v", code, got.Observations)
				}
			}
		})
	}
}

func TestSlowObservations(t *testing.T) {
	t.Parallel()
	long := 300 * time.Millisecond
	tests := []struct {
		name  string
		facts Facts
		code  string
		obs   []string
		text  string
	}{
		{
			name: "long path is not a slow handshake",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = long
				f.TLS.Duration = 2 * long
				f.HTTP.TTFB = long + 150*time.Millisecond
				return f
			}(),
			code: "ok",
		},
		{
			name: "dns absolute still fires",
			facts: func() Facts {
				f := ready()
				f.DNS.Duration = SlowDNS + time.Millisecond
				f.TCP.Duration = long
				f.TLS.Duration = 2 * long
				return f
			}(),
			code: "ok",
			obs:  []string{ObsSlowDNS},
		},
		{
			name: "dns equal to the threshold does not fire",
			facts: func() Facts {
				f := ready()
				f.DNS.Duration = SlowDNS
				f.TCP.Duration = long
				return f
			}(),
			code: "ok",
		},
		{
			name: "handshake equal to 3x does not fire",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = long
				f.TLS.Duration = HandshakeMultiple * long
				return f
			}(),
			code: "ok",
		},
		{
			name: "handshake over 3x",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = long
				f.TLS.Duration = HandshakeMultiple*long + time.Millisecond
				return f
			}(),
			code: "ok",
			obs:  []string{ObsSlowTLS},
			text: "over 3x the 300ms connect time",
		},
		{
			name: "processing equal to the limit does not fire",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = long
				f.HTTP.TTFB = long + ProcessingMultiple*long
				return f
			}(),
			code: "ok",
		},
		{
			name: "processing over 2x connect",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = long
				f.HTTP.TTFB = long + ProcessingMultiple*long + time.Millisecond
				return f
			}(),
			code: "ok",
			obs:  []string{ObsSlowProcessing},
			text: "minus the 300ms connect",
		},
		{
			name: "handshake floor on a fast path",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = time.Millisecond
				f.TLS.Duration = HandshakeFloor
				return f
			}(),
			code: "ok",
		},
		{
			name: "handshake over the floor",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = time.Millisecond
				f.TLS.Duration = HandshakeFloor + time.Millisecond
				return f
			}(),
			code: "ok",
			obs:  []string{ObsSlowTLS},
			text: "handshake floor",
		},
		{
			name: "processing floor on a fast path",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = time.Millisecond
				f.HTTP.TTFB = time.Millisecond + ProcessingFloor
				return f
			}(),
			code: "ok",
		},
		{
			name: "processing over the floor",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = time.Millisecond
				f.HTTP.TTFB = time.Millisecond + ProcessingFloor + time.Millisecond
				return f
			}(),
			code: "ok",
			obs:  []string{ObsSlowProcessing},
			text: "processing floor",
		},
		{
			name: "sub-millisecond path never flags",
			facts: func() Facts {
				f := ready()
				f.DNS.Duration = 800 * time.Microsecond
				f.TCP.Duration = 200 * time.Microsecond
				f.TLS.Duration = 2 * time.Millisecond
				f.HTTP.TTFB = 3 * time.Millisecond
				return f
			}(),
			code: "ok",
		},
		{
			name: "long connect is the baseline",
			facts: func() Facts {
				f := ready()
				f.TCP.Duration = 2 * time.Second
				f.TLS.Duration = 4 * time.Second
				f.HTTP.TTFB = 3 * time.Second
				return f
			}(),
			code: "ok",
		},
		{
			name: "no rtt omits later notes",
			facts: func() Facts {
				f := ready()
				f.TCP.Status = check.StatusSkip
				f.TCP.Code = "tcp.skipped"
				f.TCP.Duration = 0
				f.TLS.Duration = 2 * time.Second
				f.HTTP.TTFB = 2 * time.Second
				return f
			}(),
			code: "ok",
		},
		{
			name: "failed phase is not an observation",
			facts: func() Facts {
				f := ready()
				f.DNS.Status = check.StatusFail
				f.DNS.Code = "dns.timeout"
				f.DNS.Duration = SlowDNS + time.Second
				f.TCP.Status = check.StatusSkip
				f.TLS.Status = check.StatusSkip
				f.HTTP.Status = check.StatusSkip
				return f
			}(),
			code: "dns.timeout",
		},
		{
			name: "503 stays primary when dns is slow",
			facts: func() Facts {
				f := httpWarn("http.status_503")
				f.DNS.Duration = SlowDNS + time.Millisecond
				f.TCP.Duration = long
				return f
			}(),
			code: "http.status_503",
			obs:  []string{ObsSlowDNS},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Diagnose(tt.facts)
			if got.Code != tt.code {
				t.Fatalf("code %s, want %s", got.Code, tt.code)
			}
			var codes []string
			var text string
			for _, item := range got.Observations {
				codes = append(codes, item.Code)
				text += item.Text
			}
			if len(codes) != len(tt.obs) {
				t.Fatalf("obs %v, want %v\n%s", codes, tt.obs, text)
			}
			for i := range codes {
				if codes[i] != tt.obs[i] {
					t.Fatalf("obs %v, want %v", codes, tt.obs)
				}
			}
			if tt.text != "" && !strings.Contains(text, tt.text) {
				t.Fatalf("text %q", text)
			}
		})
	}
}

func TestEveryCodeRenders(t *testing.T) {
	t.Parallel()
	for _, code := range Codes() {
		if code == "ok" || code == "run.interrupted" {
			continue
		}
		got := Diagnose(factsFor(code))
		if got.Code != code {
			t.Errorf("%s diagnosed as %s (%s)", code, got.Code, got.Primary)
		}
		if got.Primary == "" || strings.Contains(got.Primary, "a phase reported") || len(got.NextSteps) == 0 {
			t.Errorf("%s text %q next %q", code, got.Primary, got.NextSteps)
		}
	}
}

func TestNoLeak(t *testing.T) {
	t.Parallel()
	const secret = "s3cret-value"
	raw := "https://user:" + secret + "@api.example.com/a?code=" + secret
	results := []check.Result{
		{Name: "dns", Status: check.StatusPass, Code: "dns.ok", Summary: raw},
		{
			Name: "tcp", Status: check.StatusWarn, Code: "tcp.v6_timeout",
			Summary: secret, Err: errors.New(raw),
		},
		{
			Name: "tls", Status: check.StatusPass, Code: "tls.valid",
			Details: tlsdiag.Details{Certificates: []tlsdiag.Cert{{
				SANs: []string{"https://evil.example/" + secret, "ok.example", "not a host"},
			}}},
		},
		{
			Name: "http", Status: check.StatusWarn, Code: "http.status_503",
			Summary: "503 " + secret,
			Details: httpdiag.Details{
				StatusCode: 503,
				Hops:       []redirect.Hop{{URL: raw}},
				Headers:    []httpdiag.Header{{Name: "Server", Value: secret}, {Name: "Retry-After", Value: secret}},
			},
		},
	}
	got := Diagnose(Collect(results))
	blob := got.Primary + "\n" + strings.Join(got.NextSteps, "\n")
	for _, item := range append(append([]Finding{}, got.Secondary...), got.Observations...) {
		blob += "\n" + item.Text
	}
	if strings.Contains(blob, secret) || strings.Contains(blob, "https://") || strings.Contains(blob, "evil.example") {
		t.Fatalf("diagnosis leaked:\n%s", blob)
	}
	if got.Code != "http.status_503" || !hasFinding(got.Secondary, "tcp.v6_timeout") {
		t.Fatalf("%s %#v", got.Code, got.Secondary)
	}
}

func TestCollectNoLocalIPv6(t *testing.T) {
	t.Parallel()
	pass := Collect([]check.Result{{
		Name: "tcp", Status: check.StatusPass, Code: "tcp.ok",
		Details: tcp.Details{NotTried: []string{"2001:db8::10"}},
	}})
	if !pass.TCP.NoLocalIPv6 {
		t.Fatal("pass did not record the flag")
	}
	got := Diagnose(pass)
	if got.Code != "ok" || len(got.Observations) != 1 || got.Observations[0].Code != ObsNoLocalIPv6 {
		t.Fatalf("%#v", got)
	}
	if got.Observations[0].Text != "This host has no IPv6 route, so IPv6 addresses were not tried." {
		t.Fatal(got.Observations[0].Text)
	}
	fail := Collect([]check.Result{{
		Name: "tcp", Status: check.StatusFail, Code: "tcp.no_local_ipv6",
		Details: tcp.Details{NotTried: []string{"2001:db8::10"}},
	}})
	if fail.TCP.NoLocalIPv6 || fail.TCP.Code != "tcp.no_local_ipv6" {
		t.Fatalf("%#v", fail.TCP)
	}
}

func TestCollectAddresses(t *testing.T) {
	t.Parallel()
	const secret = "s3cret-value"
	got := Collect([]check.Result{{
		Name: "tcp", Status: check.StatusWarn, Code: "tcp.partial",
		Details: tcp.Details{Attempts: []tcp.Attempt{
			{Family: tcp.FamilyV4, Address: "192.0.2.1:443", Outcome: tcp.OutcomeConnected},
			{Family: tcp.FamilyV4, Address: "192.0.2.2:443", Outcome: tcp.OutcomeRefused, Error: secret},
			{Family: tcp.FamilyV4, Address: secret, Outcome: tcp.OutcomeOther},
		}},
	}, {
		Name: "tls", Status: check.StatusWarn, Code: "tls.partial",
		Details: tlsdiag.Details{Address: "192.0.2.1:443", Addresses: []tlsdiag.AddressResult{
			{Address: "192.0.2.1:443", Status: check.StatusPass, Class: tlsdiag.ClassValid, FingerprintSHA256: "aa"},
			{Address: "192.0.2.4:443", Status: check.StatusFail, Class: tlsdiag.ClassExpired, FingerprintSHA256: "bb", Error: secret},
		}},
	}})
	if got.TCP.Dialed != 3 || len(got.TCP.Failed) != 2 || got.TCP.Failed[0].IP != "192.0.2.2" || got.TCP.Failed[1].IP != "" {
		t.Fatalf("tcp %+v", got.TCP)
	}
	if got.TLS.Certs != 2 || len(got.TLS.Worse) != 1 || got.TLS.Worse[0] != (BadAddress{IP: "192.0.2.4", Class: tlsdiag.ClassExpired}) {
		t.Fatalf("tls %+v", got.TLS)
	}
	d := Diagnose(got)
	text := d.Primary
	for _, item := range append(d.Secondary, d.Observations...) {
		text += item.Text
	}
	if strings.Contains(text, secret) {
		t.Fatalf("leaked: %s", text)
	}
}

func TestCollectCodes(t *testing.T) {
	t.Parallel()
	days := 12
	results := []check.Result{
		{Name: "dns", Status: check.StatusFail, Details: dns.Details{Queries: []dns.Query{
			{Type: "A", Class: dns.ClassNXDOMAIN, RCode: "NXDOMAIN"},
			{Type: "AAAA", Class: dns.ClassNXDOMAIN, RCode: "NXDOMAIN"},
		}}},
		{Name: "tcp", Status: check.StatusWarn, Details: tcp.Details{Attempts: []tcp.Attempt{
			{Family: tcp.FamilyV6, Outcome: tcp.OutcomeHostUnreachable},
			{Family: tcp.FamilyV4, Outcome: tcp.OutcomeConnected},
		}}},
		{Name: "tls", Status: check.StatusWarn, Details: tlsdiag.Details{Class: "expired", Insecure: true, DaysToExpiry: &days, Protocol: "TLS 1.2", Certificates: []tlsdiag.Cert{{SANs: []string{"ok.example"}}}}},
		{Name: "http", Status: check.StatusSkip, Details: httpdiag.Details{Reason: "interrupted"}},
	}
	got := Collect(results)
	if !got.Interrupted || got.DNS.Code != "dns.nxdomain" || got.TCP.Code != "tcp.v6_host_unreachable" {
		t.Fatalf("%#v", got)
	}
	if got.TLS.Code != "tls.expired" || !got.TLS.Insecure || got.TLS.Days == nil || *got.TLS.Days != 12 {
		t.Fatalf("tls %#v", got.TLS)
	}
	if len(got.TLS.Names) != 1 || got.TLS.Names[0] != "ok.example" {
		t.Fatalf("names %#v", got.TLS.Names)
	}
}

func ready() Facts {
	return Facts{
		DNS:  DNSFacts{Phase: Phase{Present: true, Status: check.StatusPass, Code: "dns.ok"}},
		TCP:  TCPFacts{Phase: Phase{Present: true, Status: check.StatusPass, Code: "tcp.ok"}},
		TLS:  TLSFacts{Phase: Phase{Present: true, Status: check.StatusPass, Code: "tls.valid"}},
		HTTP: HTTPFacts{Phase: Phase{Present: true, Status: check.StatusPass, Code: "http.ok"}},
	}
}

func dnsFail(code string) Facts {
	f := ready()
	f.DNS.Status = check.StatusFail
	f.DNS.Code = code
	f.TCP.Status = check.StatusSkip
	f.TLS.Status = check.StatusSkip
	f.HTTP.Status = check.StatusSkip
	return f
}

func tcpFail(code string) Facts {
	f := ready()
	f.TCP.Status = check.StatusFail
	f.TCP.Code = code
	f.TLS.Status = check.StatusSkip
	f.HTTP.Status = check.StatusSkip
	return f
}

func tlsFail(code, class string) Facts {
	f := ready()
	f.TLS.Status = check.StatusFail
	f.TLS.Code = code
	f.TLS.Class = class
	f.HTTP.Status = check.StatusSkip
	f.HTTP.Code = "http.skipped"
	return f
}

func tlsWarn(code, class, proto string) Facts {
	f := ready()
	f.TLS.Status = check.StatusWarn
	f.TLS.Code = code
	f.TLS.Class = class
	f.TLS.Protocol = proto
	return f
}

func httpWarn(code string) Facts {
	f := ready()
	f.HTTP.Status = check.StatusWarn
	f.HTTP.Code = code
	if code == "http.insecure" {
		f.HTTP.Insecure = true
	}
	if code == "http.downgrade" {
		f.HTTP.Downgrade = true
	}
	return f
}

func httpFail(code string) Facts {
	f := ready()
	f.HTTP.Status = check.StatusFail
	f.HTTP.Code = code
	return f
}

func factsFor(code string) Facts {
	switch {
	case code == "tls.insecure":
		f := ready()
		f.TLS.Status = check.StatusWarn
		f.TLS.Code = "tls.expired"
		f.TLS.Class = "expired"
		f.TLS.Insecure = true
		return f
	case strings.HasPrefix(code, "dns."):
		if code == "dns.partial" {
			f := ready()
			f.DNS.Status = check.StatusWarn
			f.DNS.Code = code
			f.DNS.AClass = dns.ClassOK
			f.DNS.AAAAClass = dns.ClassServfail
			f.DNS.AAAARCode = "REFUSED"
			return f
		}
		return dnsFail(code)
	case code == "tcp.partial", strings.HasPrefix(code, "tcp.v"):
		f := ready()
		f.TCP.Status = check.StatusWarn
		f.TCP.Code = code
		return f
	case strings.HasPrefix(code, "tcp."):
		return tcpFail(code)
	case code == "tls.expiring" || code == "tls.legacy_protocol" || code == "tls.partial":
		return tlsWarn(code, strings.TrimPrefix(code, "tls."), "TLS 1.0")
	case strings.HasPrefix(code, "tls."):
		return tlsFail(code, strings.TrimPrefix(code, "tls."))
	case code == "http.timeout" || code == "http.refused" || code == "http.redirect_loop" ||
		code == "http.hop_limit" || code == "http.tls" || code == "http.dns" || code == "http.failed" ||
		code == "http.unclassified":
		return httpFail(code)
	default:
		return httpWarn(code)
	}
}

func containsStep(steps []string, want string) bool {
	for _, step := range steps {
		if step == want {
			return true
		}
	}
	return false
}

func hasFinding(items []Finding, code string) bool {
	for _, item := range items {
		if item.Code == code {
			return true
		}
	}
	return false
}
