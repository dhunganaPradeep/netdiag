package redact

import (
	"errors"
	"net/url"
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

func TestApplyURL(t *testing.T) {
	t.Parallel()
	const secret = "s3cret-value"
	raw := "https://user:" + secret + "@api.example.com/v1/users?page=2&token=" + secret + "&access-token=" + secret + "&api_key=" + secret + "#" + secret
	got := redactURL(raw, false)
	if strings.Contains(got, secret) || strings.Contains(got, "user:") {
		t.Fatalf("secret survived: %s", got)
	}
	if !strings.Contains(got, "api.example.com/v1/users") || !strings.Contains(got, "page=2") {
		t.Fatalf("identity was removed: %s", got)
	}
	if !strings.Contains(got, "token="+Placeholder) || !strings.Contains(got, Placeholder) {
		t.Fatalf("placeholder missing: %s", got)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Fragment != Placeholder {
		t.Fatalf("fragment %q", u.Fragment)
	}
}

func TestApplyHeadersAndError(t *testing.T) {
	t.Parallel()
	const secret = "s3cret-value"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	token := "ghp_Canary7f3a9c2e1bNetdiagSecretXX" //nolint:gosec // G101 fixture must not survive redaction
	rawURL := "https://user:" + secret + "@api.example.com/a?token=" + secret
	cause := &url.Error{Op: "Get", URL: rawURL, Err: errors.New("dial failed " + token)}
	ttl := uint32(30)
	in := Input{
		Target:   "api.example.com",
		URL:      rawURL + "#" + secret,
		Insecure: true,
		Results: []check.Result{{
			Name:     "http",
			Status:   check.StatusFail,
			Summary:  "request failed " + jwt,
			Duration: time.Millisecond,
			Err:      cause,
			Details: httpdiag.Details{
				StatusCode: 500,
				Method:     "GET",
				Hops: []redirect.Hop{{
					Status: 500,
					URL:    rawURL,
				}},
				Headers: []httpdiag.Header{
					{Name: "Authorization", Value: "Bearer " + secret},
					{Name: "Set-Cookie", Value: "session=" + secret},
					{Name: "X-Api-Key", Value: secret},
					{Name: "Location", Value: "https://user:" + secret + "@next.example/a?token=" + secret},
					{Name: "Server", Value: token},
					{Name: "Content-Type", Value: "text/plain"},
				},
			},
		}, {
			Name:   "dns",
			Status: check.StatusPass,
			Details: dns.Details{
				Addresses:  dns.Addresses{V4: []dns.Address{{IP: "192.0.2.10", TTL: &ttl}}, V6: []dns.Address{}},
				CNAMEChain: []string{},
				Queries:    []dns.Query{{Type: "A", Class: dns.ClassOK, Error: "lookup " + rawURL}},
			},
		}, {
			Name:   "tcp",
			Status: check.StatusPass,
			Details: tcp.Details{
				Port:     "443",
				Attempts: []tcp.Attempt{{Family: "v4", Address: "192.0.2.10:443", Outcome: "connected"}},
			},
		}, {
			Name:   "tls",
			Status: check.StatusWarn,
			Details: tlsdiag.Details{
				Protocol: "TLS 1.3",
				Certificates: []tlsdiag.Cert{{
					Subject: "CN=example",
					SANs:    []string{"example.com"},
				}},
			},
		}},
	}
	got := Apply(in)
	blob := dump(got)
	for _, leak := range []string{secret, jwt, token, "user:" + secret} {
		if strings.Contains(blob, leak) {
			t.Fatalf("leaked %q\n%s", leak, blob)
		}
	}
	if !strings.Contains(blob, "text/plain") || !strings.Contains(blob, "192.0.2.10") || !strings.Contains(blob, "api.example.com") {
		t.Fatalf("diagnostic fields missing\n%s", blob)
	}
	if !got.Insecure() || got.Target() != "api.example.com" {
		t.Fatalf("target %#v insecure %v", got.Target(), got.Insecure())
	}
	results := got.Results()
	results[0].Summary = "mutated"
	if Apply(in).Results()[0].Summary == "mutated" {
		t.Fatal("Results shares the caller's slice")
	}
}

func dump(rep Report) string {
	var b strings.Builder
	b.WriteString(rep.Target())
	b.WriteByte('\n')
	b.WriteString(rep.URL())
	b.WriteByte('\n')
	for _, res := range rep.Results() {
		b.WriteString(res.Summary)
		b.WriteByte('\n')
		if res.Err != nil {
			b.WriteString(res.Err.Error())
			b.WriteByte('\n')
		}
		b.WriteString(dumpDetails(res.Details))
	}
	return b.String()
}

func dumpDetails(v any) string {
	switch d := v.(type) {
	case httpdiag.Details:
		var b strings.Builder
		for _, hop := range d.Hops {
			b.WriteString(hop.URL)
			b.WriteByte('\n')
		}
		for _, h := range d.Headers {
			b.WriteString(h.Name)
			b.WriteByte('=')
			b.WriteString(h.Value)
			b.WriteByte('\n')
		}
		return b.String()
	case dns.Details:
		var b strings.Builder
		for _, q := range d.Queries {
			b.WriteString(q.Error)
			b.WriteByte('\n')
		}
		for _, addr := range d.Addresses.V4 {
			b.WriteString(addr.IP)
			b.WriteByte('\n')
		}
		return b.String()
	default:
		return ""
	}
}

func TestBenignQueryKeys(t *testing.T) {
	t.Parallel()
	if !benignQuery("Page") || !benignQuery("lang") || benignQuery("code") || benignQuery("session") || benignQuery("id") {
		t.Fatal("query key allowlist")
	}
	if !sensitiveHeader("Proxy-Authorization") || !sensitiveHeader("X-Auth-Token") || sensitiveHeader("Server") {
		t.Fatal("header names")
	}
}

func TestQueryDefaultDeny(t *testing.T) {
	t.Parallel()
	const secret = "plainsecretvalue"
	raw := "https://api.example.com/hooks/550e8400-e29b-41d4-a716-446655440000?page=2&limit=10&code=" + secret + "&session=" + secret + "&id=42"
	got := redactURL(raw, false)
	if strings.Contains(got, secret) || strings.Contains(got, "id=42") {
		t.Fatalf("unlisted value survived: %s", got)
	}
	if !strings.Contains(got, "page=2") || !strings.Contains(got, "limit=10") {
		t.Fatalf("allowlist dropped: %s", got)
	}
	if !strings.Contains(got, "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("path id removed: %s", got)
	}
	if !strings.Contains(got, "code="+Placeholder) || !strings.Contains(got, "session="+Placeholder) {
		t.Fatalf("placeholder missing: %s", got)
	}
}

func TestShowQueryKeepsValuesAndScrubsTokens(t *testing.T) {
	t.Parallel()
	const secret = "plainsecretvalue"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	raw := "https://user:" + secret + "@api.example.com/a?code=" + secret + "&tok=" + jwt
	got := redactURL(raw, true)
	if strings.Contains(got, "user:"+secret) || strings.Contains(got, jwt) {
		t.Fatalf("userinfo or token survived: %s", got)
	}
	if !strings.Contains(got, "code="+secret) {
		t.Fatalf("opt-in hid the query value: %s", got)
	}
}

func TestPathTokenShape(t *testing.T) {
	t.Parallel()
	const token = "ghp_Canary7f3a9c2e1bNetdiagSecretXX" //nolint:gosec // G101 fixture must not survive redaction
	raw := "https://hooks.example.com/webhook/" + token + "/550e8400-e29b-41d4-a716-446655440000"
	got := redactURL(raw, false)
	if strings.Contains(got, token) {
		t.Fatalf("path token survived: %s", got)
	}
	if !strings.Contains(got, "550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("uuid removed: %s", got)
	}
}
