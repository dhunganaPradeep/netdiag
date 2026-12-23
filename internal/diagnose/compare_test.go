package diagnose

import (
	"strings"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

func TestCompare(t *testing.T) {
	t.Parallel()
	ok := Outcome{Host: "ok.example", Status: check.StatusPass, Code: "ok"}
	fail := func(host, code string) Outcome { return Outcome{Host: host, Status: check.StatusFail, Code: code} }
	tests := []struct {
		name    string
		in      []Outcome
		primary string
		shared  string
	}{
		{"all pass", []Outcome{ok, ok}, "From this host, no fault was detected on 2 URLs.", ""},
		{"one url", []Outcome{ok}, "From this host, no fault was detected on 1 URL.", ""},
		{
			"warning and interrupt",
			[]Outcome{ok, {Host: "b", Status: check.StatusWarn, Code: "http.status_503"}, {Host: "c", Status: check.StatusSkip, Code: "run.interrupted"}},
			"From this host, of 3 URLs, 0 failed and 1 warned. The run was interrupted before 1 finished.", "",
		},
		{"different failures", []Outcome{fail("a", "tcp.timeout"), fail("b", "tcp.refused")}, "From this host, of 2 URLs, 2 failed and 0 warned.", ""},
		{"same host twice", []Outcome{fail("a", "tcp.timeout"), fail("a", "tcp.timeout")}, "From this host, of 2 URLs, 2 failed and 0 warned.", ""},
		{"some share a cause", []Outcome{ok, fail("a", "tls.expired"), fail("b", "tls.expired")}, "From this host, of 3 URLs, 2 failed and 0 warned.", "Every failure has the same code (tls.expired)."},
		{"all share a cause", []Outcome{fail("a", "dns.timeout"), fail("b", "dns.timeout")}, "From this host, of 2 URLs, 2 failed and 0 warned.", "Every URL failed the same way (dns.timeout)."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Compare(tt.in)
			if got.Primary != tt.primary || (tt.shared == "") != (got.Shared == "") || !strings.HasPrefix(got.Shared, tt.shared) {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func BenchmarkCompare(b *testing.B) {
	in := make([]Outcome, 1000)
	for i := range in {
		in[i] = Outcome{Host: "a.example", Status: check.StatusFail, Code: "tcp.timeout"}
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = Compare(in)
	}
}
