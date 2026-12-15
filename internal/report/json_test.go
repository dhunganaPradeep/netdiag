package report_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redact"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

func TestJSONGolden(t *testing.T) {
	t.Parallel()
	ttl := uint32(60)
	days := 61
	tests := []struct {
		name string
		in   redact.Input
		opts report.JSONOptions
	}{
		{
			name: "success",
			in: redact.Input{
				Target: "api.example.com",
				URL:    "https://api.example.com/v1",
				Results: []check.Result{
					dnsPass(1200*time.Microsecond, &ttl),
					tcpPass(800 * time.Microsecond),
					tlsPass(2100*time.Microsecond, &days),
					httpPass(3500 * time.Microsecond),
				},
			},
			opts: jsonOpts(0, "https", "443"),
		},
		{
			name: "dns_fail",
			in: redact.Input{
				Target: "missing.example",
				URL:    "https://missing.example/",
				Results: []check.Result{
					{
						Name: "dns", Code: "dns.nxdomain", Status: check.StatusFail,
						Summary: "NXDOMAIN: name does not exist", Duration: 12 * time.Millisecond,
						Details: dns.Details{
							QueriedName: "missing.example", Resolver: "192.0.2.53",
							Addresses:  dns.Addresses{V4: []dns.Address{}, V6: []dns.Address{}},
							CNAMEChain: []string{},
							Queries: []dns.Query{
								{Type: "A", Class: "nxdomain", RCode: "NXDOMAIN", Duration: 12 * time.Millisecond, Resolver: "192.0.2.53"},
								{Type: "AAAA", Class: "nxdomain", RCode: "NXDOMAIN", Duration: 11 * time.Millisecond, Resolver: "192.0.2.53"},
							},
						},
						Err: errString("NXDOMAIN"),
					},
					skip("tcp", "dns failed"),
					skip("tls", "tcp skipped"),
					skip("http", "tls skipped"),
				},
			},
			opts: jsonOpts(2, "https", "443"),
		},
		{
			name: "tcp_warn",
			in: redact.Input{
				Target: "api.example.com",
				URL:    "https://api.example.com/v1",
				Results: []check.Result{
					dnsPass(4*time.Millisecond, &ttl),
					{
						Name: "tcp", Code: "tcp.v6_timeout", Status: check.StatusWarn,
						Summary: "IPv6 timed out, IPv4 reachable", Duration: 31 * time.Millisecond,
						Details: tcp.Details{
							Port: "443", Winner: "v4", Grace: 250 * time.Millisecond,
							Attempts: []tcp.Attempt{
								{Family: "v6", Address: "[2001:db8::10]:443", Outcome: "timeout", Duration: 250 * time.Millisecond},
								{Family: "v4", Address: "192.0.2.10:443", Outcome: "connected", Duration: 31 * time.Millisecond},
							},
						},
					},
					tlsPass(20*time.Millisecond, &days),
					httpPass(15 * time.Millisecond),
				},
			},
			opts: jsonOpts(1, "https", "443"),
		},
		{
			name: "tls_insecure",
			in: redact.Input{
				Target: "api.example.com", URL: "https://api.example.com/v1", Insecure: true,
				Results: []check.Result{
					dnsPass(4*time.Millisecond, nil),
					tcpPass(5 * time.Millisecond),
					{
						Name: "tls", Code: "tls.expired", Status: check.StatusWarn,
						Summary:  "would fail without --insecure: certificate expired",
						Duration: 48 * time.Millisecond,
						Details: tlsdiag.Details{
							Protocol: "TLS 1.2", Class: "expired", Insecure: true,
							Certificates: []tlsdiag.Cert{{
								Subject: "CN=api.example.com", Issuer: "CN=api.example.com",
								NotBefore: "2020-01-01T00:00:00Z", NotAfter: "2021-01-01T00:00:00Z",
								SANs: []string{"api.example.com"},
							}},
						},
					},
					httpPass(10 * time.Millisecond),
				},
			},
			opts: jsonOpts(1, "https", "443"),
		},
		{
			name: "http_503",
			in: redact.Input{
				Target: "api.example.com", URL: "https://api.example.com/v1",
				Results: []check.Result{
					dnsPass(4*time.Millisecond, nil),
					tcpPass(31 * time.Millisecond),
					tlsPass(48*time.Millisecond, &days),
					{
						Name: "http", Code: "http.status_503", Status: check.StatusWarn,
						Summary: "503 Service Unavailable", Duration: 210 * time.Millisecond,
						Details: httpdiag.Details{
							StatusCode: 503, Protocol: "HTTP/1.1", Method: "GET",
							TTFB: 20 * time.Millisecond, Total: 210 * time.Millisecond,
							Hops: []redirect.Hop{{
								Status: 503, URL: "https://api.example.com/v1", Reused: true, TTFB: 20 * time.Millisecond,
							}},
							Headers: []httpdiag.Header{{Name: "Server", Value: "example"}},
						},
					},
				},
			},
			opts: jsonOpts(1, "https", "443"),
		},
		{
			name: "redirect",
			in: redact.Input{
				Target: "api.example.com", URL: "http://api.example.com/a",
				Results: []check.Result{
					dnsPass(time.Millisecond, nil),
					{
						Name: "tcp", Code: "tcp.ok", Status: check.StatusPass,
						Summary: "port 80 reachable", Duration: 2 * time.Millisecond,
						Details: tcp.Details{
							Port: "80", Winner: "v4",
							Attempts: []tcp.Attempt{{Family: "v4", Address: "192.0.2.10:80", Outcome: "connected", Duration: 2 * time.Millisecond}},
						},
					},
					{Name: "tls", Code: "tls.skipped", Status: check.StatusSkip, Summary: "skipped: target is http", Details: tlsdiag.Details{Reason: "target is http"}},
					{
						Name: "http", Code: "http.ok", Status: check.StatusPass,
						Summary: "200 OK", Duration: 15 * time.Millisecond,
						Details: httpdiag.Details{
							StatusCode: 200, Protocol: "HTTP/1.1", Method: "GET", TTFB: 4 * time.Millisecond, Total: 15 * time.Millisecond,
							Hops: []redirect.Hop{
								{Status: 302, URL: "http://api.example.com/a", DNS: 1 * time.Millisecond, Connect: 2 * time.Millisecond, TTFB: 3 * time.Millisecond},
								{Status: 302, URL: "http://api.example.com/b", Reused: true, TTFB: 2 * time.Millisecond},
								{Status: 200, URL: "http://api.example.com/c", Reused: true, TTFB: 4 * time.Millisecond},
							},
						},
					},
				},
			},
			opts: jsonOpts(0, "http", "80"),
		},
		{
			name: "interrupt",
			in: redact.Input{
				Target: "api.example.com", URL: "https://api.example.com/v1",
				Results: []check.Result{
					dnsPass(4*time.Millisecond, nil),
					skip("tcp", "interrupted"),
					skip("tls", "interrupted"),
					skip("http", "interrupted"),
				},
			},
			opts: func() report.JSONOptions {
				o := jsonOpts(130, "https", "443")
				o.Interrupted = true
				return o
			}(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := renderJSON(t, tt.in, tt.opts)
			assertOneDocument(t, got)
			path := filepath.Join("testdata", "json", tt.name+".golden")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) //nolint:gosec // G304 test golden under testdata
			if err != nil {
				t.Fatalf("read golden: %v\n--- got ---\n%s", err, got)
			}
			if got != string(want) {
				t.Fatalf("golden mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
			}
			var doc report.Document
			dec := json.NewDecoder(strings.NewReader(got))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&doc); err != nil {
				t.Fatalf("strict decode: %v", err)
			}
			if doc.SchemaVersion != report.SchemaVersion || len(doc.Phases) != 4 {
				t.Fatalf("version %d phases %d", doc.SchemaVersion, len(doc.Phases))
			}
			names := []string{"dns", "tcp", "tls", "http"}
			for i, name := range names {
				if doc.Phases[i].Name != name {
					t.Fatalf("phase %d %s", i, doc.Phases[i].Name)
				}
				if _, err := json.Marshal(doc.Phases[i].Details); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestJSONRejectsUnknownFields(t *testing.T) {
	t.Parallel()
	phase := []byte(`{"name":"dns","code":"dns.ok","status":"PASS","summary":"ok","duration_us":1,"details":{"extra":true}}`)
	var got report.Phase
	if err := json.Unmarshal(phase, &got); err == nil {
		t.Fatal("unknown detail field was accepted")
	}
	unknown := []byte(`{"name":"icmp","code":"icmp.ok","status":"PASS","summary":"ok","duration_us":1,"details":{}}`)
	if err := json.Unmarshal(unknown, &got); err == nil {
		t.Fatal("unknown phase was accepted")
	}
}

func TestJSONSanitizesHostileStrings(t *testing.T) {
	t.Parallel()
	hostile := "ok\x1b[2J\x1b]0;owned\a\u202eevil\u202c\nline"
	long := strings.Repeat("A", 300)
	in := redact.Input{
		Target: "api.example.com",
		URL:    "https://api.example.com/" + hostile,
		Results: []check.Result{
			{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: hostile, Duration: time.Millisecond},
			{Name: "tcp", Code: "tcp.ok", Status: check.StatusPass, Summary: "ok", Duration: time.Millisecond},
			{
				Name: "tls", Code: "tls.valid", Status: check.StatusPass, Summary: "ok",
				Details: tlsdiag.Details{Certificates: []tlsdiag.Cert{{Subject: hostile}}},
			},
			{
				Name: "http", Code: "http.ok", Status: check.StatusPass, Summary: long,
				Details: httpdiag.Details{
					Headers: []httpdiag.Header{{Name: "Server", Value: hostile}},
					Hops:    []redirect.Hop{{URL: "https://api.example.com/" + hostile, Status: 200}},
				},
			},
		},
	}
	got := renderJSON(t, in, jsonOpts(0, "https", "443"))
	for _, bad := range []string{"\x1b", "\a", "\u202e", "\u202c", `\u001b`, `\u0007`, `\u202e`} {
		if strings.Contains(got, bad) {
			t.Fatalf("hostile sequence %q survived\n%s", bad, got)
		}
	}
	var doc report.Document
	if err := json.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(doc.Phases[0].Summary, "owned") && strings.ContainsAny(doc.Phases[0].Summary, "\x1b\a") {
		t.Fatalf("summary %q", doc.Phases[0].Summary)
	}
	if !strings.Contains(doc.Phases[0].Summary, "owned") || !strings.Contains(doc.Phases[0].Summary, "evil") {
		t.Fatalf("printable tail dropped: %q", doc.Phases[0].Summary)
	}
	summary := []rune(doc.Phases[3].Summary)
	if len(summary) != 256 || !strings.HasSuffix(doc.Phases[3].Summary, "...") {
		t.Fatalf("cap %d %q", len(summary), doc.Phases[3].Summary[len(doc.Phases[3].Summary)-8:])
	}
}

func TestJSONCanary(t *testing.T) {
	t.Parallel()
	const canary = "ghp_Canary7f3a9c2e1bNetdiagSecretXX" //nolint:gosec // G101 fixture must not appear in output
	raw := "https://user:" + canary + "@api.example.com/a?code=" + canary + "&page=1"
	base := []check.Result{
		{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "ok " + canary},
		{Name: "tcp", Code: "tcp.ok", Status: check.StatusPass, Summary: "ok"},
		{Name: "tls", Code: "tls.valid", Status: check.StatusPass, Summary: "ok"},
		{
			Name: "http", Code: "http.status_503", Status: check.StatusWarn,
			Summary: "503 " + canary, Err: errString("boom " + canary),
			Details: httpdiag.Details{
				StatusCode: 503,
				Headers: []httpdiag.Header{
					{Name: "Authorization", Value: "Bearer " + canary},
					{Name: "Cookie", Value: "session=" + canary},
					{Name: "Set-Cookie", Value: "session=" + canary},
					{Name: "Server", Value: canary},
				},
				Hops: []redirect.Hop{{Status: 503, URL: raw}},
			},
		},
	}
	for _, show := range []bool{false, true} {
		in := redact.Input{Target: "api.example.com", URL: raw, ShowQuery: show, Results: base}
		got := renderJSON(t, in, jsonOpts(1, "https", "443"))
		if strings.Contains(got, canary) {
			t.Fatalf("show=%v leaked\n%s", show, got)
		}
		if !strings.Contains(got, "REDACTED") || !strings.Contains(got, "page=1") {
			t.Fatalf("show=%v lost identity\n%s", show, got)
		}
	}
}

func TestJSONDNSDegraded(t *testing.T) {
	t.Parallel()
	in := redact.Input{
		Target: "api.example.com", URL: "https://api.example.com/",
		Results: []check.Result{{
			Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "ok",
			Details: dns.Details{Degraded: true, Note: "classification degraded"},
		}},
	}
	var doc report.Document
	if err := json.Unmarshal([]byte(renderJSON(t, in, jsonOpts(0, "https", "443"))), &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.Options.DNSDegraded {
		t.Fatal("dns_degraded was false")
	}
	det, ok := doc.Phases[0].Details.(report.DNSDetails)
	if !ok || !det.Degraded || det.Note != "classification degraded" {
		t.Fatalf("%T %#v", doc.Phases[0].Details, det)
	}
}

func TestJSONDurationMicroseconds(t *testing.T) {
	t.Parallel()
	in := redact.Input{
		Target: "api.example.com", URL: "https://api.example.com/",
		Results: []check.Result{
			{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "ok", Duration: 1200 * time.Microsecond},
			{Name: "tcp", Code: "tcp.ok", Status: check.StatusPass, Summary: "ok", Duration: 800 * time.Microsecond},
			{Name: "tls", Code: "tls.valid", Status: check.StatusPass, Summary: "ok", Duration: 2100 * time.Microsecond},
			{Name: "http", Code: "http.ok", Status: check.StatusPass, Summary: "ok", Duration: 3500 * time.Microsecond},
		},
	}
	var doc report.Document
	if err := json.Unmarshal([]byte(renderJSON(t, in, jsonOpts(0, "https", "443"))), &doc); err != nil {
		t.Fatal(err)
	}
	var sum int64
	for _, phase := range doc.Phases {
		sum += phase.DurationUS
	}
	if sum != 7600 {
		t.Fatalf("duration_us sum %d, want 7600", sum)
	}
}

func TestJSONPretty(t *testing.T) {
	t.Parallel()
	opts := jsonOpts(0, "https", "443")
	opts.Pretty = true
	got := renderJSON(t, redact.Input{
		Target: "api.example.com", URL: "https://api.example.com/",
		Results: []check.Result{
			{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "ok"},
		},
	}, opts)
	if !strings.Contains(got, "\n  \"schema_version\": 1") {
		t.Fatalf("not indented:\n%s", got)
	}
	assertOneDocument(t, got)
}

func renderJSON(t *testing.T, in redact.Input, opts report.JSONOptions) string {
	t.Helper()
	rep := redact.Apply(in)
	diag := diagnose.Diagnose(diagnose.Collect(in.Results))
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, rep, diag, opts); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func assertOneDocument(t *testing.T, raw string) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	var doc report.Document
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("extra json: %v", err)
	}
	if strings.Contains(raw, "NETDIAG") || strings.Contains(raw, "WARNING:") {
		t.Fatalf("human text in json:\n%s", raw)
	}
}

func jsonOpts(code int, scheme, port string) report.JSONOptions {
	return report.JSONOptions{
		Version:  "dev",
		Now:      time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC),
		ExitCode: code,
		Scheme:   scheme,
		Port:     port,
	}
}

func dnsPass(d time.Duration, ttl *uint32) check.Result {
	var v4 []dns.Address
	if ttl != nil {
		v4 = []dns.Address{{IP: "192.0.2.10", TTL: ttl}}
	}
	return check.Result{
		Name: "dns", Code: "dns.ok", Status: check.StatusPass,
		Summary: "A and AAAA records resolved", Duration: d,
		Details: dns.Details{
			QueriedName: "api.example.com", Resolver: "192.0.2.53",
			Addresses:  dns.Addresses{V4: v4, V6: []dns.Address{{IP: "2001:db8::10", TTL: ttl}}},
			CNAMEChain: []string{"cdn.example.com"},
			Queries: []dns.Query{
				{Type: "A", Class: "ok", RCode: "NOERROR", Duration: 4 * time.Millisecond, Resolver: "192.0.2.53"},
				{Type: "AAAA", Class: "ok", RCode: "NOERROR", Duration: 4 * time.Millisecond, Resolver: "192.0.2.53"},
			},
		},
	}
}

func tcpPass(d time.Duration) check.Result {
	return check.Result{
		Name: "tcp", Code: "tcp.ok", Status: check.StatusPass,
		Summary: "port 443 reachable", Duration: d,
		Details: tcp.Details{
			Port: "443", Winner: "v4",
			Attempts: []tcp.Attempt{{Family: "v4", Address: "192.0.2.10:443", Outcome: "connected", Duration: 1 * time.Millisecond}},
		},
	}
}

func tlsPass(d time.Duration, days *int) check.Result {
	return check.Result{
		Name: "tls", Code: "tls.valid", Status: check.StatusPass,
		Summary: "certificate valid, expires in 61d", Duration: d,
		Details: tlsdiag.Details{
			Protocol: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", ALPN: "h2",
			Class: "valid", DaysToExpiry: days,
			Certificates: []tlsdiag.Cert{{
				Subject: "CN=api.example.com", Issuer: "CN=Example Root",
				NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-08-01T00:00:00Z",
				SANs: []string{"api.example.com"}, KeyType: "ECDSA", KeySize: 256,
				SignatureAlgorithm: "ECDSA-SHA256", FingerprintSHA256: "abcd",
			}},
		},
	}
}

func httpPass(d time.Duration) check.Result {
	return check.Result{
		Name: "http", Code: "http.ok", Status: check.StatusPass,
		Summary: "200 OK", Duration: d,
		Details: httpdiag.Details{
			StatusCode: 200, Protocol: "HTTP/1.1", Method: "GET",
			TTFB: 5 * time.Millisecond, Total: d,
			Hops: []redirect.Hop{{Status: 200, URL: "https://api.example.com/v1", Reused: true, TTFB: 5 * time.Millisecond}},
		},
	}
}

func skip(name, reason string) check.Result {
	res := check.Result{
		Name: name, Code: name + ".skipped", Status: check.StatusSkip,
		Summary: "skipped: " + reason,
	}
	switch name {
	case "dns":
		res.Details = dns.Details{Reason: reason}
	case "tcp":
		res.Details = tcp.Details{Reason: reason}
	case "tls":
		res.Details = tlsdiag.Details{Reason: reason}
	default:
		res.Details = httpdiag.Details{Reason: reason}
	}
	return res
}
