package report_test

import (
	"bytes"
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

func TestGolden(t *testing.T) {
	t.Parallel()
	ttl := uint32(60)
	long := strings.Repeat("A", 300)
	hostile := "ok\x1b[2J\x1b]0;owned\a\u202eevil\u202c\nline"
	tests := []struct {
		name    string
		in      redact.Input
		verbose bool
	}{
		{
			name: "pass",
			in: redact.Input{
				Target: "api.example.com",
				URL:    "https://api.example.com/v1",
				Results: []check.Result{
					{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "A and AAAA records resolved (12ms)"},
					{Name: "tcp", Code: "tcp.ok", Status: check.StatusPass, Summary: "port 443 reachable (31ms)"},
					{Name: "tls", Code: "tls.valid", Status: check.StatusPass, Summary: "certificate valid, expires in 61d (48ms)"},
					{Name: "http", Code: "http.ok", Status: check.StatusPass, Summary: "200 OK (210ms)"},
				},
			},
		},
		{
			name: "warn",
			in: redact.Input{
				Target: "api.example.com",
				URL:    "https://api.example.com/v1",
				Results: []check.Result{
					{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "A record resolved; no AAAA record (12ms)"},
					{Name: "tcp", Code: "tcp.ok", Status: check.StatusPass, Summary: "port 443 reachable (31ms)"},
					{Name: "tls", Code: "tls.valid", Status: check.StatusPass, Summary: "certificate valid, expires in 61d (48ms)"},
					{Name: "http", Code: "http.status_503", Status: check.StatusWarn, Summary: "503 Service Unavailable (210ms)"},
				},
			},
		},
		{
			name: "fail",
			in: redact.Input{
				Target: "missing.example",
				URL:    "https://missing.example/",
				Results: []check.Result{
					{Name: "dns", Code: "dns.nxdomain", Status: check.StatusFail, Summary: "NXDOMAIN: name does not exist (12ms)"},
					{Name: "tcp", Status: check.StatusSkip, Summary: "skipped: dns failed"},
					{Name: "tls", Status: check.StatusSkip, Summary: "skipped: tcp skipped"},
					{Name: "http", Status: check.StatusSkip, Summary: "skipped: tls skipped"},
				},
			},
		},
		{
			name: "skip",
			in: redact.Input{
				Target: "127.0.0.1",
				URL:    "http://127.0.0.1/health",
				Results: []check.Result{
					{Name: "dns", Status: check.StatusSkip, Summary: "skipped: target is an IP literal"},
					{Name: "tcp", Status: check.StatusPass, Summary: "port 80 reachable (4ms)"},
					{Name: "tls", Status: check.StatusSkip, Summary: "skipped: target is http"},
					{Name: "http", Status: check.StatusPass, Summary: "200 OK (15ms)"},
				},
			},
		},
		{
			name: "insecure",
			in: redact.Input{
				Target:   "api.example.com",
				URL:      "https://api.example.com/v1",
				Insecure: true,
				Results: []check.Result{
					{Name: "dns", Code: "dns.ok", Status: check.StatusPass, Summary: "A record resolved; no AAAA record (12ms)"},
					{Name: "tcp", Code: "tcp.ok", Status: check.StatusPass, Summary: "port 443 reachable (31ms)"},
					{
						Name: "tls", Code: "tls.expired", Status: check.StatusWarn,
						Summary: "would fail without --insecure: certificate expired (48ms)",
						Details: tlsdiag.Details{Class: "expired", Insecure: true},
					},
					{
						Name: "http", Code: "http.insecure", Status: check.StatusWarn,
						Summary: "200 OK; would fail without --insecure: certificate expired (80ms)",
						Details: httpdiag.Details{StatusCode: 200, InsecureTLS: true},
					},
				},
			},
		},
		{
			name:    "verbose",
			verbose: true,
			in: redact.Input{ //nolint:gosec // G101 fixture URL is already redacted
				Target: "api.example.com",
				URL:    "https://user:REDACTED@api.example.com/v1?page=1",
				Results: []check.Result{
					{
						Name: "dns", Status: check.StatusPass, Summary: "A record resolved; no AAAA record (12ms)",
						Details: dns.Details{
							QueriedName: "api.example.com",
							Resolver:    "192.0.2.53",
							Addresses:   dns.Addresses{V4: []dns.Address{{IP: "192.0.2.10", TTL: &ttl}}, V6: []dns.Address{}},
							CNAMEChain:  []string{"cdn.example.com"},
							Queries:     []dns.Query{{Type: "A", Class: "ok", RCode: "NOERROR", Duration: 4 * time.Millisecond, Resolver: "192.0.2.53"}},
						},
					},
					{
						Name: "tcp", Status: check.StatusWarn, Summary: "IPv6 timed out, IPv4 reachable (31ms)",
						Details: tcp.Details{
							Port: "443", Winner: "v4", Grace: 250 * time.Millisecond,
							Attempts: []tcp.Attempt{
								{Family: "v6", Address: "2001:db8::10:443", Outcome: "timeout", Duration: 250 * time.Millisecond},
								{Family: "v4", Address: "192.0.2.10:443", Outcome: "connected", Duration: 31 * time.Millisecond},
							},
						},
					},
					{
						Name: "tls", Status: check.StatusPass, Summary: "certificate valid, expires in 61d (48ms)",
						Details: tlsdiag.Details{
							Protocol: "TLS 1.3",
							Cipher:   "TLS_AES_128_GCM_SHA256",
							ALPN:     "h2",
							Class:    "valid",
							Certificates: []tlsdiag.Cert{{
								Subject:           "CN=api.example.com",
								Issuer:            "CN=Example Root",
								NotBefore:         "2026-06-01T00:00:00Z",
								NotAfter:          "2026-08-01T00:00:00Z",
								FingerprintSHA256: "abcd",
								SANs:              []string{"api.example.com"},
							}},
						},
					},
					{
						Name: "http", Status: check.StatusWarn, Summary: "503 Service Unavailable (210ms)",
						Err: errString("upstream reset"),
						Details: httpdiag.Details{
							StatusCode: 503,
							Protocol:   "HTTP/1.1",
							Method:     "GET",
							TTFB:       20 * time.Millisecond,
							Downgrade:  true,
							ProxyNote:  "netdiag connected directly; HTTP_PROXY is set and was not used",
							ProxyEnv:   []string{"HTTP_PROXY"},
							Hops: []redirect.Hop{{
								Status: 503, URL: "https://api.example.com/v1?page=1", Reused: true, TTFB: 20 * time.Millisecond,
							}},
							Headers: []httpdiag.Header{{Name: "Server", Value: "example"}},
							Date: &httpdiag.DateInfo{
								Date: "2026-06-01T00:00:05Z", Skew: 5000 * time.Millisecond, Skewed: true,
							},
						},
					},
				},
			},
		},
		{
			name:    "hostile",
			verbose: true,
			in: redact.Input{
				Target: "api.example.com",
				URL:    "https://api.example.com/" + hostile,
				Results: []check.Result{
					{Name: "dns", Status: check.StatusPass, Summary: "A record resolved (12ms)"},
					{Name: "tcp", Status: check.StatusPass, Summary: "port 443 reachable (31ms)"},
					{
						Name: "tls", Status: check.StatusPass, Summary: "certificate valid (48ms)",
						Details: tlsdiag.Details{Certificates: []tlsdiag.Cert{{
							Subject: hostile, Issuer: "CN=root", FingerprintSHA256: "ab",
						}}},
					},
					{
						Name: "http", Status: check.StatusWarn, Summary: hostile + " " + long,
						Details: httpdiag.Details{Headers: []httpdiag.Header{{Name: "Server", Value: hostile}}},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := redact.Apply(tt.in)
			diag := diagnose.Diagnose(diagnose.Collect(tt.in.Results))
			var buf bytes.Buffer
			if err := report.Write(&buf, rep, diag, report.Options{Verbose: tt.verbose}); err != nil {
				t.Fatal(err)
			}
			got := buf.String()
			if tt.name == "hostile" {
				if strings.ContainsAny(got, "\x1b\a") || strings.ContainsRune(got, '\u202e') {
					t.Fatalf("control characters survived:\n%q", got)
				}
			}
			path := filepath.Join("testdata", tt.name+".golden")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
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
		})
	}
}

type errString string

func (e errString) Error() string { return string(e) }
