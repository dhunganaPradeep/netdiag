package httpdiag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/testserver/certs"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

var fixedNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func TestChainedLoopback(t *testing.T) {
	srv := startTLS(t, "api.example.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Request-Id", "req-chain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "BODYSECRET")
	}), false)
	raw := joinPath(srv.URL, "/health?token=secret")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resolver := &mapResolver{ip: "127.0.0.1"}
	tgt, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	dnsCheck := dns.New(tgt, resolver)
	var tcpCheck *tcp.Check
	var tlsCheck *tlsdiag.Check
	var httpCheck *Check
	defer func() {
		if httpCheck != nil {
			_ = httpCheck.Close()
		}
	}()
	defer func() {
		if tlsCheck != nil {
			_ = tlsCheck.Close()
		}
	}()
	defer func() {
		if tcpCheck != nil {
			_ = tcpCheck.Close()
		}
	}()

	dnsRes := dnsCheck.Run(ctx)
	if dnsRes.Status != check.StatusPass {
		t.Fatalf("dns %s: %s", dnsRes.Status, dnsRes.Summary)
	}
	tcpCheck = tcp.New(tgt, dnsRes, nil)
	tcpRes := tcpCheck.Run(ctx)
	if tcpRes.Status != check.StatusPass && tcpRes.Status != check.StatusWarn {
		t.Fatalf("tcp %s: %s (%v)", tcpRes.Status, tcpRes.Summary, tcpRes.Err)
	}
	tlsCheck = tlsdiag.New(tgt, tcpRes, tcpCheck, tlsdiag.Options{
		Roots: srv.Roots,
		Now:   func() time.Time { return fixedNow },
	})
	tlsRes := tlsCheck.Run(ctx)
	if tlsRes.Status != check.StatusPass {
		t.Fatalf("tls %s: %s (%v)", tlsRes.Status, tlsRes.Summary, tlsRes.Err)
	}
	httpCheck = New(tgt, raw, tcpRes, tcpCheck, tlsRes, tlsCheck, Options{
		Roots:    srv.Roots,
		Resolver: resolver,
		Now:      func() time.Time { return fixedNow },
	})
	got := httpCheck.Run(ctx)
	if got.Status != check.StatusPass {
		t.Fatalf("http %s: %s (%v)", got.Status, got.Summary, got.Err)
	}
	if bare(got.Summary) != "200 OK" {
		t.Fatalf("summary %q", got.Summary)
	}
	if strings.Contains(got.Summary, "secret") || (got.Err != nil && strings.Contains(got.Err.Error(), "secret")) {
		t.Fatalf("summary or error leaked the query: %q %v", got.Summary, got.Err)
	}
	det := httpDetails(t, got)
	if len(det.Hops) != 1 || !strings.Contains(det.Hops[0].URL, "token=secret") || !det.Hops[0].Reused {
		t.Fatalf("hop %+v", det.Hops)
	}
	if det.Protocol != "HTTP/1.1" && det.Protocol != "h2" {
		t.Fatalf("protocol %q", det.Protocol)
	}
	if det.Date == nil || det.Date.Skewed {
		t.Fatalf("date %#v", det.Date)
	}
	blob, err := json.Marshal(det)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "BODYSECRET") {
		t.Fatalf("body stored in details: %s", blob)
	}
	if !strings.Contains(string(blob), "req-chain") {
		t.Fatalf("request id missing: %s", blob)
	}
	took, fresh := counts(httpCheck)
	if took != 1 || fresh != 0 {
		t.Fatalf("handoff took %d fresh %d", took, fresh)
	}
	if resolver.count("api.example.test") != 2 {
		t.Fatalf("dns hits %#v", resolver.snapshot())
	}
}

func TestStatusClasses(t *testing.T) {
	extra := func(code int) http.Header {
		h := make(http.Header)
		if code == http.StatusUnauthorized {
			h.Set("Server", "should-stay-in-details")
		}
		if code == http.StatusTooManyRequests || code >= 500 {
			h.Set("Retry-After", "120")
			h.Set("Server", "upstream")
			h.Set("Via", "1.1 cache")
		}
		return h
	}
	tests := []struct {
		name    string
		code    int
		want    check.Status
		summary string
		extra   bool
	}{
		{name: "200", code: 200, want: check.StatusPass, summary: "200 OK"},
		{name: "401", code: 401, want: check.StatusWarn, summary: "401 Unauthorized"},
		{name: "403", code: 403, want: check.StatusWarn, summary: "403 Forbidden"},
		{name: "404", code: 404, want: check.StatusWarn, summary: "404 Not Found"},
		{name: "429", code: 429, want: check.StatusWarn, summary: "429 Too Many Requests; retry-after: 120; server: upstream; via: 1.1 cache", extra: true},
		{name: "500", code: 500, want: check.StatusWarn, summary: "500 Internal Server Error; retry-after: 120; server: upstream; via: 1.1 cache", extra: true},
		{name: "502", code: 502, want: check.StatusWarn, summary: "502 Bad Gateway; retry-after: 120; server: upstream; via: 1.1 cache", extra: true},
		{name: "503", code: 503, want: check.StatusWarn, summary: "503 Service Unavailable; retry-after: 120; server: upstream; via: 1.1 cache", extra: true},
		{name: "504", code: 504, want: check.StatusWarn, summary: "504 Gateway Timeout; retry-after: 120; server: upstream; via: 1.1 cache", extra: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code := tt.code
			srv := startTLS(t, "127.0.0.1", statusHandler(code, extra(code)), false)
			raw := joinPath(srv.URL, "/status")
			op := openIP(t, raw, srv.Roots, false)
			if op.tlsRes.Status != check.StatusPass {
				t.Fatalf("tls %s: %s", op.tlsRes.Status, op.tlsRes.Summary)
			}
			got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots})
			if got.Status != tt.want || bare(got.Summary) != tt.summary {
				t.Fatalf("status %s summary %q, want %s %q", got.Status, got.Summary, tt.want, tt.summary)
			}
			if !tt.extra && strings.Contains(bare(got.Summary), "server:") {
				t.Fatalf("summary should not append Server: %q", got.Summary)
			}
			if got.Status == check.StatusWarn && got.Err != nil {
				t.Fatalf("warn set Err: %v", got.Err)
			}
		})
	}
}

func TestRedirectChainAndHeaders(t *testing.T) {
	var second http.Header
	var mu sync.Mutex
	var srvB *loopServer
	handlerB := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		second = r.Header.Clone()
		mu.Unlock()
		if r.URL.Path == "/b2" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/b2", http.StatusFound)
	})
	b := startTLS(t, "127.0.0.1", handlerB, false)
	srvB = &b
	a := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, joinPath(srvB.URL, "/b1"), http.StatusFound)
	}), false)
	raw := joinPath(a.URL, "/start")
	roots := combineRoots(t, a.Bundle, b.Bundle)
	op := openIP(t, raw, roots, false)
	got, h := runHTTP(t, op, raw, Options{
		Roots: roots,
		Headers: []Header{
			{Name: "Authorization", Value: "Bearer s3cret"},
			{Name: "Cookie", Value: "session=s3cret"},
			{Name: "Proxy-Authorization", Value: "Basic s3cret"},
			{Name: "X-Debug", Value: "keep"},
		},
	})
	if got.Status != check.StatusPass || bare(got.Summary) != "200 OK" {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	det := httpDetails(t, got)
	if len(det.Hops) != 3 {
		t.Fatalf("hops %d %+v", len(det.Hops), det.Hops)
	}
	if !det.Hops[0].Reused || det.Hops[1].Reused {
		t.Fatalf("reuse %+v %+v", det.Hops[0], det.Hops[1])
	}
	if det.Hops[2].Reused != true {
		t.Fatalf("same-origin hop on B was not reused: %+v", det.Hops[2])
	}
	took, fresh := counts(h)
	if took != 1 || fresh != 1 {
		t.Fatalf("took %d fresh %d", took, fresh)
	}
	mu.Lock()
	gotHdr := second.Clone()
	mu.Unlock()
	if gotHdr.Get("Authorization") != "" || gotHdr.Get("Cookie") != "" || gotHdr.Get("Proxy-Authorization") != "" {
		t.Fatalf("sensitive headers forwarded: %#v", gotHdr)
	}
	if gotHdr.Get("X-Debug") != "keep" {
		t.Fatalf("X-Debug = %q", gotHdr.Get("X-Debug"))
	}
	if strings.Contains(got.Summary, "s3cret") {
		t.Fatalf("summary leaked header: %q", got.Summary)
	}
}

func TestSameOriginReusesConnection(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			if r.Header.Get("Authorization") != "Bearer keep" {
				http.Error(w, "missing auth", http.StatusForbidden)
				return
			}
			http.Redirect(w, r, "/b", http.StatusFound)
		default:
			if r.Header.Get("Authorization") != "Bearer keep" {
				http.Error(w, "missing auth", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	}), false)
	raw := joinPath(srv.URL, "/a")
	op := openIP(t, raw, srv.Roots, false)
	got, h := runHTTP(t, op, raw, Options{
		Roots:   srv.Roots,
		Headers: []Header{{Name: "Authorization", Value: "Bearer keep"}},
	})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	det := httpDetails(t, got)
	if len(det.Hops) != 2 || !det.Hops[0].Reused || !det.Hops[1].Reused {
		t.Fatalf("hops %+v", det.Hops)
	}
	_, fresh := counts(h)
	if fresh != 0 {
		t.Fatalf("fresh dials %d", fresh)
	}
}

func TestConnectionCloseDialsAgain(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Connection", "close")
		http.Redirect(w, r, "/next", http.StatusFound)
	}), false)
	raw := joinPath(srv.URL, "/first")
	op := openIP(t, raw, srv.Roots, false)
	got, h := runHTTP(t, op, raw, Options{Roots: srv.Roots})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	det := httpDetails(t, got)
	if len(det.Hops) != 2 || !det.Hops[0].Reused || det.Hops[1].Reused {
		t.Fatalf("hops %+v", det.Hops)
	}
	took, fresh := counts(h)
	if took != 1 || fresh != 1 {
		t.Fatalf("took %d fresh %d", took, fresh)
	}
}

func TestRedirectLoopAndLimit(t *testing.T) {
	t.Run("loop", func(t *testing.T) {
		var hits atomic.Int32
		const loc = "/loop?token=secret"
		srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, loc, http.StatusFound)
		}), false)
		raw := joinPath(srv.URL, loc)
		limit := 4
		op := openIP(t, raw, srv.Roots, false)
		got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots, MaxRedirects: &limit})
		if got.Status != check.StatusFail || bare(got.Summary) != "redirect loop" {
			t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
		}
		if hits.Load() != 1 {
			t.Fatalf("hits %d", hits.Load())
		}
		if strings.Contains(got.Summary, "secret") || (got.Err != nil && strings.Contains(got.Err.Error(), "secret")) {
			t.Fatalf("leaked query: %q %v", got.Summary, got.Err)
		}
		det := httpDetails(t, got)
		if len(det.Hops) != 1 || !strings.Contains(det.Hops[0].URL, "token=secret") {
			t.Fatalf("hops %+v", det.Hops)
		}
	})
	t.Run("limit", func(t *testing.T) {
		var hits atomic.Int32
		srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/n/"))
			http.Redirect(w, r, "/n/"+strconv.Itoa(n+1), http.StatusFound)
		}), false)
		raw := joinPath(srv.URL, "/n/0")
		limit := 2
		op := openIP(t, raw, srv.Roots, false)
		got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots, MaxRedirects: &limit})
		if got.Status != check.StatusFail || bare(got.Summary) != "too many redirects" {
			t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
		}
		if hits.Load() != 3 {
			t.Fatalf("hits %d", hits.Load())
		}
	})
}

func TestDowngradeAndNoFollow(t *testing.T) {
	t.Run("downgrade", func(t *testing.T) {
		plain := startPlain(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain, http.StatusFound)
		}), false)
		raw := joinPath(srv.URL, "/go")
		op := openIP(t, raw, srv.Roots, false)
		got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots})
		if got.Status != check.StatusWarn || !strings.Contains(bare(got.Summary), "200 OK") || !strings.Contains(got.Summary, "redirected from https to http") {
			t.Fatalf("%s %q", got.Status, got.Summary)
		}
		if !httpDetails(t, got).Downgrade {
			t.Fatal("downgrade flag not set")
		}
	})
	t.Run("no follow", func(t *testing.T) {
		var hits atomic.Int32
		srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, "/next?token=secret", http.StatusFound)
		}), false)
		raw := joinPath(srv.URL, "/first")
		op := openIP(t, raw, srv.Roots, false)
		got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots, NoFollow: true})
		if got.Status != check.StatusWarn || bare(got.Summary) != "302 Found" {
			t.Fatalf("%s %q", got.Status, got.Summary)
		}
		if strings.Contains(got.Summary, "secret") {
			t.Fatalf("summary leaked location: %q", got.Summary)
		}
		det := httpDetails(t, got)
		if len(det.Hops) != 1 || hits.Load() != 1 {
			t.Fatalf("hops %+v hits %d", det.Hops, hits.Load())
		}
		if headerValue(det, "Location") == "" || !strings.Contains(headerValue(det, "Location"), "token=secret") {
			t.Fatalf("location %#v", det.Headers)
		}
	})
}

func TestMethodHeaderAndSecrets(t *testing.T) {
	gotMethod := make(chan string, 1)
	gotHeader := make(chan string, 1)
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod <- r.Method
		gotHeader <- r.Header.Get("X-Test")
		w.Header().Set("Set-Cookie", "session=s3cret")
		w.Header().Set("Authorization", "Bearer s3cret")
		w.Header().Set("X-Request-Id", "req-1")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "BODYSECRET")
	}), false)
	raw := joinPath(srv.URL, "/m")
	op := openIP(t, raw, srv.Roots, false)
	got, _ := runHTTP(t, op, raw, Options{
		Roots:   srv.Roots,
		Method:  "HEAD",
		Headers: []Header{{Name: "X-Test", Value: "yes"}},
	})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	if m := <-gotMethod; m != "HEAD" {
		t.Fatalf("method %s", m)
	}
	if v := <-gotHeader; v != "yes" {
		t.Fatalf("header %q", v)
	}
	det := httpDetails(t, got)
	blob, err := json.Marshal(det)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob) + got.Summary
	if strings.Contains(text, "s3cret") || strings.Contains(text, "BODYSECRET") {
		t.Fatalf("secret recorded: %s", text)
	}
	if headerValue(det, "X-Request-Id") != "req-1" {
		t.Fatalf("headers %#v", det.Headers)
	}
}

func TestDateSkew(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Date", fixedNow.Add(-10*time.Minute).UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
	}), false)
	raw := joinPath(srv.URL, "/")
	op := openIP(t, raw, srv.Roots, false)
	got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	det := httpDetails(t, got)
	if det.Date == nil || !det.Date.Skewed || det.Date.Skew < DateSkewLimit {
		t.Fatalf("date %#v", det.Date)
	}
}

func TestProxyNote(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false)
	raw := joinPath(srv.URL, "/")
	op := openIP(t, raw, srv.Roots, false)
	got, _ := runHTTP(t, op, raw, Options{
		Roots: srv.Roots,
		Getenv: func(key string) string {
			if key == "HTTP_PROXY" {
				return "http://user:s3cret@proxy.invalid:8080"
			}
			return ""
		},
	})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	det := httpDetails(t, got)
	if !strings.Contains(det.ProxyNote, "HTTP_PROXY") || !strings.Contains(det.ProxyNote, "connected directly") {
		t.Fatalf("note %q", det.ProxyNote)
	}
	blob, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "s3cret") || strings.Contains(string(blob), "proxy.invalid") || strings.Contains(got.Summary, "s3cret") {
		t.Fatalf("proxy value leaked: %s", blob)
	}
}

func TestCrossHostUsesResolver(t *testing.T) {
	resolver := &mapResolver{ip: "127.0.0.1"}
	var b loopServer
	handlerB := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	b = startTLS(t, "www.example.test", handlerB, false)
	a := startTLS(t, "api.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, joinPath(b.URL, "/land"), http.StatusFound)
	}), false)
	roots := combineRoots(t, a.Bundle, b.Bundle)
	raw := joinPath(a.URL, "/start")
	op := openNamed(t, raw, roots, resolver, false)
	if op.tlsRes.Status != check.StatusPass {
		t.Fatalf("tls %s: %s", op.tlsRes.Status, op.tlsRes.Summary)
	}
	before := resolver.count("api.example.test")
	got, _ := runHTTP(t, op, raw, Options{Roots: roots, Resolver: resolver})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	if resolver.count("api.example.test") != before {
		t.Fatalf("original name resolved again: %#v", resolver.snapshot())
	}
	if resolver.count("www.example.test") == 0 {
		t.Fatalf("redirect target was not resolved: %#v", resolver.snapshot())
	}
	det := httpDetails(t, got)
	if len(det.Hops) != 2 || det.Hops[1].Reused {
		t.Fatalf("hops %+v", det.Hops)
	}
}

func TestFreshTLSVerification(t *testing.T) {
	var next atomic.Value
	good := startTLS(t, "api.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loc, _ := next.Load().(string)
		http.Redirect(w, r, loc, http.StatusFound)
	}), false)
	bad := startTLS(t, "other.example.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false)
	next.Store(joinPath(bad.URL, "/land"))
	resolver := &mapResolver{ip: "127.0.0.1"}
	raw := joinPath(good.URL, "/start")

	t.Run("untrusted fails", func(t *testing.T) {
		op := openNamed(t, raw, good.Roots, resolver, false)
		got, _ := runHTTP(t, op, raw, Options{Roots: good.Roots, Resolver: resolver})
		if got.Status != check.StatusFail || !strings.Contains(got.Summary, "untrusted") {
			t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
		}
	})
	t.Run("insecure downgrades", func(t *testing.T) {
		op := openNamed(t, raw, good.Roots, resolver, false)
		got, _ := runHTTP(t, op, raw, Options{Roots: good.Roots, Resolver: resolver, Insecure: true})
		if got.Status != check.StatusWarn || !strings.Contains(got.Summary, tlsdiag.InsecureSummaryPrefix) {
			t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
		}
		det := httpDetails(t, got)
		if len(det.Hops) < 2 || !strings.Contains(det.Hops[len(det.Hops)-1].TLSNote, "would fail without --insecure") {
			t.Fatalf("hops %+v", det.Hops)
		}
	})
}

func TestCancelSlowFirstByte(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	t.Cleanup(func() {
		once.Do(func() { close(release) })
	})
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}), false)
	raw := joinPath(srv.URL, "/slow")
	op := openIP(t, raw, srv.Roots, false)
	if op.tlsRes.Status != check.StatusPass {
		t.Fatalf("tls %s: %s", op.tlsRes.Status, op.tlsRes.Summary)
	}
	h := New(op.tgt, raw, op.tcpRes, op.tcp, op.tlsRes, op.tls, Options{Roots: srv.Roots, Now: func() time.Time { return fixedNow }})
	t.Cleanup(func() { _ = h.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan check.Result, 1)
	go func() { done <- h.Run(ctx) }()
	wait, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	select {
	case <-entered:
	case <-wait.Done():
		t.Fatal("server did not see the request")
	}
	cancel()
	got := <-done
	if got.Status != check.StatusFail || bare(got.Summary) != "request timed out" {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	if got.Err != nil && strings.Contains(got.Err.Error(), "://") {
		t.Fatalf("error contains a URL: %v", got.Err)
	}
}

func TestTLSFailSkipsHTTP(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false)
	other, err := certs.Issue(certs.Request{Host: "other.example", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	raw := joinPath(srv.URL, "/")
	op := openIP(t, raw, other.Roots, false)
	if op.tlsRes.Status != check.StatusFail {
		t.Fatalf("tls %s: %s", op.tlsRes.Status, op.tlsRes.Summary)
	}
	got, h := runHTTP(t, op, raw, Options{Roots: other.Roots})
	if got.Status != check.StatusSkip || got.Summary != "skipped: tls failed" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if h.dial != nil {
		t.Fatal("http dialed after tls failed")
	}
	conn := op.tls.Conn()
	if conn == nil {
		t.Fatal("http took the tls connection")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPURLUsesTCPConnection(t *testing.T) {
	plain := startPlain(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	raw := joinPath(plain, "/ok")
	op := openPlain(t, raw)
	if op.tlsRes.Status != check.StatusSkip {
		t.Fatalf("tls %s: %s", op.tlsRes.Status, op.tlsRes.Summary)
	}
	got, h := runHTTP(t, op, raw, Options{})
	if got.Status != check.StatusPass || bare(got.Summary) != "200 OK" {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	if httpDetails(t, got).Protocol != "HTTP/1.1" {
		t.Fatalf("protocol %+v", httpDetails(t, got))
	}
	took, fresh := counts(h)
	if took != 1 || fresh != 0 {
		t.Fatalf("took %d fresh %d", took, fresh)
	}
}

func TestHTTP2(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), true)
	raw := joinPath(srv.URL, "/")
	op := openIP(t, raw, srv.Roots, false)
	got, _ := runHTTP(t, op, raw, Options{Roots: srv.Roots})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
	if httpDetails(t, got).Protocol != "h2" {
		t.Fatalf("protocol %+v", httpDetails(t, got))
	}
}

func TestHopTLSNoteChangesHTTPStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		note   string
		code   int
		want   check.Status
		substr string
	}{
		{
			name:   "insecure downgrade warns a 200",
			note:   tlsdiag.InsecureSummaryPrefix + "certificate expired",
			code:   http.StatusOK,
			want:   check.StatusWarn,
			substr: tlsdiag.InsecureSummaryPrefix,
		},
		{
			name: "expiry note stays pass",
			note: "certificate expires in 10d",
			code: http.StatusOK,
			want: check.StatusPass,
		},
		{
			name:   "insecure downgrade keeps a 503 a warning and names it",
			note:   tlsdiag.InsecureSummaryPrefix + "untrusted root",
			code:   http.StatusServiceUnavailable,
			want:   check.StatusWarn,
			substr: tlsdiag.InsecureSummaryPrefix,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := assemble(outcome{
				code:     tt.code,
				haveResp: true,
				hops:     []redirect.Hop{{Status: tt.code, TLSNote: tt.note}},
			})
			if got.Status != tt.want {
				t.Fatalf("status %s, want %s (%q)", got.Status, tt.want, got.Summary)
			}
			if tt.substr != "" && !strings.Contains(got.Summary, tt.substr) {
				t.Fatalf("summary %q, want substring %q", got.Summary, tt.substr)
			}
			if tt.substr == "" && strings.Contains(got.Summary, tlsdiag.InsecureSummaryPrefix) {
				t.Fatalf("summary %q names an insecure downgrade", got.Summary)
			}
		})
	}
}

func TestFailKeepsInsecureNote(t *testing.T) {
	t.Parallel()
	got := assemble(outcome{
		transport: errLoop,
		hops: []redirect.Hop{{
			Status:  http.StatusFound,
			TLSNote: tlsdiag.InsecureSummaryPrefix + "certificate expired",
		}},
	})
	if got.Status != check.StatusFail {
		t.Fatalf("status %s", got.Status)
	}
	if !strings.Contains(got.Summary, "redirect loop") || !strings.Contains(got.Summary, tlsdiag.InsecureSummaryPrefix) {
		t.Fatalf("summary %q", got.Summary)
	}
}

func TestInsecureTLSStillRunsHTTP(t *testing.T) {
	srv := startTLS(t, "127.0.0.1", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), false)
	other, err := certs.Issue(certs.Request{Host: "other.example", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	raw := joinPath(srv.URL, "/")
	op := openIP(t, raw, other.Roots, true)
	if op.tlsRes.Status != check.StatusWarn {
		t.Fatalf("tls %s: %s", op.tlsRes.Status, op.tlsRes.Summary)
	}
	got, _ := runHTTP(t, op, raw, Options{Roots: other.Roots, Insecure: true})
	// The original target's downgrade is the TLS row. Hop 1 reuses that
	// connection and records no TLS note, so a 200 stays PASS.
	if got.Status != check.StatusPass || bare(got.Summary) != "200 OK" {
		t.Fatalf("%s %q (%v)", got.Status, got.Summary, got.Err)
	}
}

type loopServer struct {
	URL    string
	Roots  *x509.CertPool
	Bundle certs.Bundle
}

func startTLS(t *testing.T, host string, h http.Handler, h2 bool) loopServer {
	t.Helper()
	req := certs.Request{Now: fixedNow}
	if ip := net.ParseIP(host); ip != nil {
		req.IP = ip
	} else {
		req.Host = host
	}
	bundle, err := certs.Issue(req)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{bundle.Server},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	srv := &http.Server{
		Handler:           dated(h),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	if h2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
		srv.TLSConfig = cfg
	} else {
		srv.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	}
	tlsLn := tls.NewListener(ln, cfg)
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	return loopServer{
		URL:    "https://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/",
		Roots:  bundle.Roots,
		Bundle: bundle,
	}
}

func startPlain(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:           dated(h),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	return "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) + "/"
}

func dated(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if w.Header().Get("Date") == "" {
			w.Header().Set("Date", fixedNow.UTC().Format(http.TimeFormat))
		}
		h.ServeHTTP(w, r)
	})
}

type opened struct {
	tgt    target.Target
	tcp    *tcp.Check
	tls    *tlsdiag.Check
	tcpRes check.Result
	tlsRes check.Result
}

func openIP(t *testing.T, raw string, roots *x509.CertPool, insecure bool) opened {
	t.Helper()
	tgt, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	dnsRes := check.Result{
		Name:    "dns",
		Status:  check.StatusSkip,
		Summary: "skipped: target is an IP literal",
		Details: dns.Details{Reason: dns.ReasonIPLiteral},
	}
	return openPhases(t, tgt, dnsRes, roots, insecure)
}

func openPlain(t *testing.T, raw string) opened {
	t.Helper()
	return openIP(t, raw, nil, false)
}

func openNamed(t *testing.T, raw string, roots *x509.CertPool, resolver dns.Resolver, insecure bool) opened {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tgt, err := target.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	dnsRes := dns.New(tgt, resolver).Run(ctx)
	if dnsRes.Status != check.StatusPass && dnsRes.Status != check.StatusWarn {
		t.Fatalf("dns %s: %s", dnsRes.Status, dnsRes.Summary)
	}
	return openPhases(t, tgt, dnsRes, roots, insecure)
}

func openPhases(t *testing.T, tgt target.Target, dnsRes check.Result, roots *x509.CertPool, insecure bool) opened {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tcpCheck := tcp.New(tgt, dnsRes, nil)
	t.Cleanup(func() { _ = tcpCheck.Close() })
	tcpRes := tcpCheck.Run(ctx)
	if tcpRes.Status != check.StatusPass && tcpRes.Status != check.StatusWarn {
		t.Fatalf("tcp %s: %s (%v)", tcpRes.Status, tcpRes.Summary, tcpRes.Err)
	}
	tlsCheck := tlsdiag.New(tgt, tcpRes, tcpCheck, tlsdiag.Options{
		Roots:    roots,
		Insecure: insecure,
		Now:      func() time.Time { return fixedNow },
	})
	t.Cleanup(func() { _ = tlsCheck.Close() })
	tlsRes := tlsCheck.Run(ctx)
	return opened{tgt: tgt, tcp: tcpCheck, tls: tlsCheck, tcpRes: tcpRes, tlsRes: tlsRes}
}

func runHTTP(t *testing.T, op opened, raw string, opts Options) (check.Result, *Check) {
	t.Helper()
	if opts.Now == nil {
		opts.Now = func() time.Time { return fixedNow }
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := New(op.tgt, raw, op.tcpRes, op.tcp, op.tlsRes, op.tls, opts)
	t.Cleanup(func() { _ = h.Close() })
	return h.Run(ctx), h
}

func statusHandler(code int, extra http.Header) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for k, vs := range extra {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, "BODYSECRET")
	})
}

func joinPath(origin, path string) string {
	return strings.TrimRight(origin, "/") + path
}

func bare(summary string) string {
	if i := strings.LastIndex(summary, " ("); i >= 0 && strings.HasSuffix(summary, "ms)") {
		return summary[:i]
	}
	return summary
}

func httpDetails(t *testing.T, res check.Result) Details {
	t.Helper()
	d, ok := res.Details.(Details)
	if !ok {
		t.Fatalf("details %T", res.Details)
	}
	return d
}

func headerValue(d Details, name string) string {
	key := http.CanonicalHeaderKey(name)
	for _, h := range d.Headers {
		if h.Name == key {
			return h.Value
		}
	}
	return ""
}

func counts(h *Check) (int32, int32) {
	if h == nil || h.dial == nil {
		return 0, 0
	}
	return h.dial.took.Load(), h.dial.fresh.Load()
}

func combineRoots(t *testing.T, bundles ...certs.Bundle) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, b := range bundles {
		if !pool.AppendCertsFromPEM(b.RootPEM) {
			t.Fatal("append root")
		}
	}
	return pool
}

type mapResolver struct {
	mu   sync.Mutex
	ip   string
	hits []string
}

func (m *mapResolver) Lookup(ctx context.Context, name string, qtype dns.RRType) dns.Answer {
	m.mu.Lock()
	m.hits = append(m.hits, name+" "+strconv.Itoa(int(qtype)))
	m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return dns.Answer{Class: dns.ClassTimeout, Err: err, Resolver: "fake"}
	}
	if qtype == dns.TypeAAAA {
		return dns.Answer{Class: dns.ClassNodata, RCode: "NOERROR", Resolver: "fake"}
	}
	return dns.Answer{
		Class:    dns.ClassOK,
		RCode:    "NOERROR",
		Resolver: "fake",
		Addrs:    []dns.Address{{IP: m.ip}},
	}
}

func (m *mapResolver) count(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	prefix := name + " "
	for _, hit := range m.hits {
		if strings.HasPrefix(hit, prefix) {
			n++
		}
	}
	return n
}

func (m *mapResolver) snapshot() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.hits))
	copy(out, m.hits)
	return out
}
