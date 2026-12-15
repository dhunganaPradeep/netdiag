package httpdiag

import (
	"net/http"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
)

func TestAssemble(t *testing.T) {
	t.Parallel()
	now := fixedNow
	h := http.Header{}
	h.Set("Date", now.Format(http.TimeFormat))
	h.Set("Set-Cookie", "session=s3cret")
	h.Set("Server", "upstream")
	h.Set("Retry-After", "30")
	got := assemble(outcome{
		code:     http.StatusServiceUnavailable,
		proto:    "HTTP/1.1",
		header:   h,
		method:   MethodGET,
		now:      now.Add(10 * time.Minute),
		haveResp: true,
		hops: []redirect.Hop{{
			Status: http.StatusServiceUnavailable,
			URL:    "https://api.example/v1?token=secret",
		}},
	})
	if got.Status != check.StatusWarn {
		t.Fatalf("status %s", got.Status)
	}
	const want = "503 Service Unavailable; retry-after: 30; server: upstream"
	if got.Summary != want {
		t.Fatalf("summary %q", got.Summary)
	}
	if len(got.Details.(Details).Hops) != 1 || got.Details.(Details).Hops[0].URL == "" {
		t.Fatal("hop URL dropped")
	}
	det, ok := got.Details.(Details)
	if !ok || det.Date == nil || !det.Date.Skewed {
		t.Fatalf("details %#v", got.Details)
	}
	for _, hdr := range det.Headers {
		if hdr.Name == "Set-Cookie" || hdr.Value == "session=s3cret" {
			t.Fatalf("cookie recorded: %#v", det.Headers)
		}
	}
}
