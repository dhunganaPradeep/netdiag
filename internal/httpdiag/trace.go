package httpdiag

import (
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/redirect"
)

// recorder collects one hop's timings. Redirects call begin before each request.
type recorder struct {
	mu         sync.Mutex
	dns        time.Duration
	connect    time.Duration
	tls        time.Duration
	gotAt      time.Time
	first      time.Time
	reused     bool
	wasHandoff bool
	note       string

	hops   []redirect.Hop
	code   int
	proto  string
	header http.Header
	have   bool
}

func (r *recorder) begin() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dns = 0
	r.connect = 0
	r.tls = 0
	r.gotAt = time.Time{}
	r.first = time.Time{}
	r.reused = false
	r.wasHandoff = false
	r.note = ""
}

func (r *recorder) markHandoff() {
	r.mu.Lock()
	r.wasHandoff = true
	r.mu.Unlock()
}

func (r *recorder) setDNS(d time.Duration)     { r.setDur(&r.dns, d) }
func (r *recorder) setConnect(d time.Duration) { r.setDur(&r.connect, d) }
func (r *recorder) setTLS(d time.Duration)     { r.setDur(&r.tls, d) }

func (r *recorder) setDur(dst *time.Duration, d time.Duration) {
	r.mu.Lock()
	*dst = d
	r.mu.Unlock()
}

func (r *recorder) setNote(note string) {
	r.mu.Lock()
	r.note = note
	r.mu.Unlock()
}

func (r *recorder) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			r.mu.Lock()
			r.gotAt = time.Now()
			r.reused = info.Reused || r.wasHandoff
			r.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			r.mu.Lock()
			if r.first.IsZero() {
				r.first = time.Now()
			}
			r.mu.Unlock()
		},
	}
}

func (r *recorder) finish(req *http.Request, resp *http.Response) {
	if req == nil || req.URL == nil || resp == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hops = append(r.hops, redirect.Hop{
		Status:  resp.StatusCode,
		URL:     req.URL.String(),
		DNS:     nonNeg(r.dns),
		Connect: nonNeg(r.connect),
		TLS:     nonNeg(r.tls),
		TTFB:    r.ttfb(),
		Reused:  r.reused,
		TLSNote: r.note,
	})
	r.code = resp.StatusCode
	r.proto = protocolOf(resp)
	r.header = resp.Header.Clone()
	r.have = true
}

func (r *recorder) ttfb() time.Duration {
	if r.first.IsZero() || r.gotAt.IsZero() || r.first.Before(r.gotAt) {
		return 0
	}
	return r.first.Sub(r.gotAt)
}

func (r *recorder) snapshot() (hops []redirect.Hop, code int, proto string, hdr http.Header, have bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	hops = make([]redirect.Hop, len(r.hops))
	copy(hops, r.hops)
	return hops, r.code, r.proto, r.header, r.have
}

func protocolOf(resp *http.Response) string {
	if resp == nil {
		return ""
	}
	if resp.ProtoMajor == 2 {
		return "h2"
	}
	if resp.Proto != "" {
		return resp.Proto
	}
	return "HTTP/1.1"
}

type hopTransport struct {
	base http.RoundTripper
	rec  *recorder
}

func (h hopTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h.rec.begin()
	resp, err := h.base.RoundTrip(req)
	h.rec.finish(req, resp)
	return resp, err
}
