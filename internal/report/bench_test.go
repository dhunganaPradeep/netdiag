package report_test

import (
	"io"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redact"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

func BenchmarkWrite(b *testing.B) {
	rep := redact.Apply(redact.Input{ //nolint:gosec // G101 fixture URL is already redacted
		Target:   "api.example.com",
		URL:      "https://user:REDACTED@api.example.com/v1?token=REDACTED&page=1",
		Insecure: true,
		Results: []check.Result{
			{Name: "dns", Status: check.StatusPass, Summary: "A record resolved (12ms)"},
			{Name: "tcp", Status: check.StatusPass, Summary: "port 443 reachable (31ms)"},
			{
				Name: "tls", Status: check.StatusWarn, Summary: "certificate expires in 10d (48ms)",
				Details: tlsdiag.Details{
					Protocol: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256",
					Certificates: []tlsdiag.Cert{{
						Subject: "CN=api.example.com", Issuer: "CN=root",
						NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-06-11T00:00:00Z",
						FingerprintSHA256: "abcd", SANs: []string{"api.example.com"},
					}},
				},
			},
			{
				Name: "http", Status: check.StatusWarn, Summary: "503 Service Unavailable (210ms)",
				Details: httpdiag.Details{
					StatusCode: 503, Protocol: "HTTP/1.1", Method: "GET",
					Hops: []redirect.Hop{{
						Status: 503, URL: "https://api.example.com/v1?page=1", Reused: true,
					}},
					Headers: []httpdiag.Header{{Name: "Server", Value: "example"}, {Name: "Via", Value: "1.1 proxy"}},
				},
			},
		},
	})
	diag := diagnose.Diagnose(diagnose.Collect(rep.Results()))
	opts := report.Options{Verbose: true}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := report.Write(io.Discard, rep, diag, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWriteJSON(b *testing.B) {
	rep := redact.Apply(redact.Input{ //nolint:gosec // G101 fixture URL is already redacted
		Target:   "api.example.com",
		URL:      "https://user:REDACTED@api.example.com/v1?token=REDACTED&page=1",
		Insecure: true,
		Results: []check.Result{
			{Name: "dns", Status: check.StatusPass, Code: "dns.ok", Summary: "A record resolved (12ms)", Duration: 12 * time.Millisecond},
			{Name: "tcp", Status: check.StatusPass, Code: "tcp.ok", Summary: "port 443 reachable (31ms)", Duration: 31 * time.Millisecond},
			{
				Name: "tls", Status: check.StatusWarn, Code: "tls.expiring", Summary: "certificate expires in 10d (48ms)",
				Duration: 48 * time.Millisecond,
				Details: tlsdiag.Details{
					Protocol: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", Class: "expiring",
					Certificates: []tlsdiag.Cert{{
						Subject: "CN=api.example.com", Issuer: "CN=root",
						NotBefore: "2026-06-01T00:00:00Z", NotAfter: "2026-06-11T00:00:00Z",
						FingerprintSHA256: "abcd", SANs: []string{"api.example.com"},
					}},
				},
			},
			{
				Name: "http", Status: check.StatusWarn, Code: "http.status_503", Summary: "503 Service Unavailable (210ms)",
				Duration: 210 * time.Millisecond,
				Details: httpdiag.Details{
					StatusCode: 503, Protocol: "HTTP/1.1", Method: "GET", TTFB: 20 * time.Millisecond,
					Hops: []redirect.Hop{{
						Status: 503, URL: "https://api.example.com/v1?page=1", Reused: true, TTFB: 20 * time.Millisecond,
					}},
					Headers: []httpdiag.Header{{Name: "Server", Value: "example"}, {Name: "Via", Value: "1.1 proxy"}},
				},
			},
		},
	})
	diag := diagnose.Diagnose(diagnose.Collect(rep.Results()))
	opts := report.JSONOptions{
		Version: "dev", Now: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC),
		ExitCode: 1, Scheme: "https", Port: "443", IPv6Route: true,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := report.WriteJSON(io.Discard, rep, diag, opts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWriteListItem(b *testing.B) {
	rep := redact.Apply(redact.Input{Target: "api.example.com", URL: "https://api.example.com/v1?page=1"})
	diag := diagnose.Diagnosis{Code: "http.status_503", Primary: "From this host, the service is unavailable."}
	b.ReportAllocs()
	for b.Loop() {
		if err := report.WriteListItem(io.Discard, rep, diag, check.StatusWarn, report.Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
