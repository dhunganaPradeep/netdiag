package redact

import (
	"errors"
	"net/url"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
)

func BenchmarkApply(b *testing.B) {
	const secret = "ghp_Canary7f3a9c2e1bNetdiagSecretXX" //nolint:gosec // G101 fixture must not survive redaction
	raw := "https://user:" + secret + "@api.example.com/v1?token=" + secret + "&page=1#" + secret
	cause := &url.Error{Op: "Get", URL: raw, Err: errors.New("dial " + secret)}
	in := Input{
		Target:   "api.example.com",
		URL:      raw,
		Insecure: true,
		Results: []check.Result{{
			Name:    "http",
			Status:  check.StatusWarn,
			Summary: "503 Service Unavailable; server: " + secret,
			Err:     cause,
			Details: httpdiag.Details{
				StatusCode: 503,
				Hops:       []redirect.Hop{{Status: 503, URL: raw}},
				Headers: []httpdiag.Header{
					{Name: "Server", Value: secret},
					{Name: "Authorization", Value: "Bearer " + secret},
					{Name: "Location", Value: raw},
				},
			},
		}},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		sink = Apply(in)
	}
}

var sink Report
