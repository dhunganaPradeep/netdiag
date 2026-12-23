package diagnose

import (
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

func BenchmarkDiagnose(b *testing.B) {
	f := httpWarn("http.status_503")
	f.TCP.Status = check.StatusWarn
	f.TCP.Code = "tcp.v6_timeout"
	f.TLS.Status = check.StatusWarn
	f.TLS.Code = "tls.expiring"
	f.DNS.Duration = SlowDNS + 1
	f.TCP.Duration = 300 * time.Millisecond
	f.TLS.Duration = HandshakeMultiple*f.TCP.Duration + time.Millisecond
	f.HTTP.TTFB = f.TCP.Duration + ProcessingMultiple*f.TCP.Duration + time.Millisecond
	f.HTTP.Proxy = []string{"HTTPS_PROXY"}
	f.TCP.NoLocalIPv6 = true
	b.ReportAllocs()
	for b.Loop() {
		Diagnose(f)
	}
}
