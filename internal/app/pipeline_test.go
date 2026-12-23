package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redact"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/testserver/certs"
)

func TestRunLoopback(t *testing.T) {
	t.Parallel()
	ok := startTLS(t, net.ParseIP("127.0.0.1"), "", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, ok.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := startTLS(t, nil, "example.com", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "demo")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(unavailable.Close)
	chain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(chain.Close)

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + ln.Addr().String() + "/"
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		args     []string
		wantCode int
		want     []string
		forbid   []string
	}{
		{
			name:     "success",
			args:     []string{"check", "--cacert", ca, "--timeout", "5s", ok.url},
			wantCode: ExitOK,
			want:     []string{"[PASS]", "HTTP Response", "200", "no fault was detected"},
		},
		{
			name:     "bad cert",
			args:     []string{"check", "--timeout", "5s", bad.url},
			wantCode: ExitFailure,
			want:     []string{"[FAIL]", "hostname mismatch", "skipped:"},
		},
		{
			name:     "503",
			args:     []string{"check", "--timeout", "5s", unavailable.URL},
			wantCode: ExitWarning,
			want:     []string{"[WARN]", "503", "server error", "check upstream application and server logs."},
		},
		{
			name:     "redirect chain",
			args:     []string{"check", "-v", "--timeout", "5s", chain.URL + "/a"},
			wantCode: ExitOK,
			want:     []string{"hop 1:", "hop 2:", "hop 3:", "200"},
		},
		{
			name:     "refused",
			args:     []string{"check", "--timeout", "2s", refused},
			wantCode: ExitFailure,
			want:     []string{"[FAIL]", "refused", "skipped:"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code := runBuffers(t, tt.args, constructors{})
			if code != tt.wantCode {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, tt.wantCode, stdout, stderr)
			}
			for _, part := range tt.want {
				if !strings.Contains(stdout, part) {
					t.Fatalf("stdout missing %q\n%s", part, stdout)
				}
			}
			for _, part := range tt.forbid {
				if strings.Contains(stdout, part) || strings.Contains(stderr, part) {
					t.Fatalf("output contains %q\nstdout:\n%s\nstderr:\n%s", part, stdout, stderr)
				}
			}
		})
	}
}

func TestRunDNSFailure(t *testing.T) {
	t.Parallel()
	stdout, stderr, code := runBuffers(t, []string{"check", "--timeout", "2s", "https://nx.example/health"}, constructors{
		newDNS: func(tgt target.Target, _ dns.SystemOptions) (*dns.Check, error) {
			return dns.New(tgt, nxResolver{}), nil
		},
	})
	if code != ExitFailure {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "NXDOMAIN") || !strings.Contains(stdout, "skipped:") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestRunInterrupt(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	ready := make(chan context.CancelFunc, 1)
	done := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- run([]string{"check", "--timeout", "15s", "--overall-timeout", "20s", srv.URL}, &stdout, &stderr, constructors{
			route: stubRoute,
			notify: func(parent context.Context) (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(parent)
				ready <- cancel
				return ctx, cancel
			},
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not see the request")
	}
	select {
	case cancel := <-ready:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("interrupt hook was not installed")
	}
	select {
	case code := <-done:
		if code != ExitInterrupted {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "interrupted") {
			t.Fatalf("stdout:\n%s", stdout.String())
		}
		if strings.Contains(stdout.String(), "[FAIL]") {
			t.Fatalf("cancellation reported as a failure:\n%s", stdout.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check did not return after cancel")
	}
}

func TestRunOverallTimeout(t *testing.T) {
	t.Parallel()
	stdout, stderr, code := runBuffers(t, []string{"check", "--timeout", "0s", "--overall-timeout", "0s", "http://127.0.0.1:9/"}, constructors{})
	if code != ExitFailure {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "[FAIL]") || !strings.Contains(stdout, "skipped:") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestShowQuery(t *testing.T) {
	t.Parallel()
	secret := plainSecret()
	jwt := fakeJWT()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	raw := srv.URL + "/a?page=2&code=" + secret + "&tok=" + jwt
	hidden, _, code := runBuffers(t, []string{"check", "-v", "--timeout", "5s", raw}, constructors{})
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, hidden)
	}
	if strings.Contains(hidden, secret) || strings.Contains(hidden, jwt) {
		t.Fatalf("query value leaked\n%s", hidden)
	}
	if !strings.Contains(hidden, "page=2") || !strings.Contains(hidden, "code="+redact.Placeholder) {
		t.Fatalf("allowlist or placeholder missing\n%s", hidden)
	}
	shown, _, code := runBuffers(t, []string{"check", "-v", "--show-query", "--timeout", "5s", raw}, constructors{})
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, shown)
	}
	if !strings.Contains(shown, "WARNING: --show-query is set") || !strings.Contains(shown, "code="+secret) {
		t.Fatalf("opt-in missing\n%s", shown)
	}
	if strings.Contains(shown, jwt) {
		t.Fatalf("token shape survived --show-query\n%s", shown)
	}
}

func TestCanary(t *testing.T) {
	t.Parallel()
	canary := githubToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session="+canary)
		w.Header().Set("Location", "https://user:"+canary+"@example.com/next?token="+canary)
		w.Header().Set("Server", canary)
		w.Header().Set("X-Request-Id", r.Header.Get("Authorization"))
		w.Header().Set("X-Correlation-Id", r.Header.Get("Cookie"))
		w.Header().Set("X-Trace-Id", r.Header.Get("X-Api-Key"))
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("user", canary)
	u.Path = "/start"
	u.RawQuery = "token=" + url.QueryEscape(canary) + "&code=" + url.QueryEscape(canary) + "&page=1"
	stdout, stderr, code := runBuffers(t, []string{
		"check", "-v", "--timeout", "5s",
		"-H", "Authorization: Bearer " + canary,
		"-H", "Cookie: session=" + canary,
		"-H", "X-Api-Key: " + canary,
		u.String(),
	}, constructors{})
	if code != ExitWarning {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if strings.Contains(stdout, canary) || strings.Contains(stderr, canary) {
		t.Fatalf("canary leaked\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "page=1") || !strings.Contains(stdout, redact.Placeholder) {
		t.Fatalf("redacted report lost the request identity\n%s", stdout)
	}

	cause := &url.Error{
		Op:  "Get",
		URL: "https://user:" + canary + "@example.com/a?token=" + canary + "#" + canary,
		Err: errors.New("boom " + canary),
	}
	rep := redact.Apply(redact.Input{
		Target: "example.com",
		URL:    cause.URL,
		Results: []check.Result{{
			Name:    "http",
			Status:  check.StatusFail,
			Summary: "request failed " + canary,
			Err:     cause,
			Details: httpdiag.Details{
				Headers: []httpdiag.Header{
					{Name: "Set-Cookie", Value: "session=" + canary},
					{Name: "Authorization", Value: "Bearer " + canary},
					{Name: "Location", Value: "https://example.com/?token=" + canary},
				},
				Hops: []redirect.Hop{{Status: 500, URL: cause.URL}},
			},
		}},
	})
	var buf bytes.Buffer
	diag := diagnose.Diagnose(diagnose.Collect(rep.Results()))
	if err := report.Write(&buf, rep, diag, report.Options{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), canary) {
		t.Fatalf("renderer leaked canary:\n%s", buf.String())
	}
}

func TestRunJSON(t *testing.T) {
	t.Parallel()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Windows can serve a loopback request within one clock tick. Reply
		// after the clock moves, so the phase has a duration on every system.
		for start := time.Now(); time.Since(start) <= 0; {
			runtime.Gosched()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ok.Close)
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(unavailable.Close)
	fixed := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	ctor := constructors{now: func() time.Time { return fixed }}

	stdout, stderr, code := runBuffers(t, []string{"check", "--json", "--timeout", "5s", ok.URL}, ctor)
	if code != ExitOK || stderr != "" {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
	}
	doc := decodeJSONDoc(t, stdout)
	if doc.SchemaVersion != 1 || doc.Tool.Name != "netdiag" || doc.Tool.Version != Version {
		t.Fatalf("tool %#v version field %d", doc.Tool, doc.SchemaVersion)
	}
	if doc.GeneratedAt != "2026-12-14T09:00:00Z" || doc.Status != "PASS" || doc.Interrupted || doc.ExitCode != 0 {
		t.Fatalf("header %#v", doc)
	}
	if len(doc.Phases) != 4 || doc.Phases[0].Name != "dns" || doc.Phases[3].Name != "http" {
		t.Fatalf("phases %#v", doc.Phases)
	}
	if doc.Diagnosis.Code != "ok" || doc.Phases[3].DurationUS <= 0 {
		t.Fatalf("diagnosis %s duration %d", doc.Diagnosis.Code, doc.Phases[3].DurationUS)
	}

	pretty, prettyErr, prettyCode := runBuffers(t, []string{"check", "--json", "--pretty", "--timeout", "5s", ok.URL}, ctor)
	if prettyCode != ExitOK || prettyErr != "" || !strings.Contains(pretty, "\n  \"schema_version\": 1") {
		t.Fatalf("pretty exit %d\n%s\n%s", prettyCode, prettyErr, pretty)
	}
	decodeJSONDoc(t, pretty)

	failOut, failErr, failCode := runBuffers(t, []string{"check", "--json", "--timeout", "2s", "https://nx.example/health"}, constructors{
		now: ctor.now,
		newDNS: func(tgt target.Target, _ dns.SystemOptions) (*dns.Check, error) {
			return dns.New(tgt, nxResolver{}), nil
		},
	})
	if failCode != ExitFailure || failErr != "" {
		t.Fatalf("dns exit %d\n%s\n%s", failCode, failErr, failOut)
	}
	failDoc := decodeJSONDoc(t, failOut)
	if failDoc.ExitCode != ExitFailure || failDoc.Status != "FAIL" || failDoc.Phases[0].Code != "dns.nxdomain" {
		t.Fatalf("%s %s %s", failDoc.Status, failDoc.Phases[0].Code, failDoc.Diagnosis.Code)
	}
	if failDoc.Phases[1].Status != "SKIP" || failDoc.Phases[2].Status != "SKIP" || failDoc.Phases[3].Status != "SKIP" {
		t.Fatalf("dependents ran: %#v", failDoc.Phases)
	}

	warnOut, warnErr, warnCode := runBuffers(t, []string{"check", "--json", "--timeout", "5s", unavailable.URL}, ctor)
	if warnCode != ExitWarning || warnErr != "" {
		t.Fatalf("503 exit %d\n%s\n%s", warnCode, warnErr, warnOut)
	}
	warnDoc := decodeJSONDoc(t, warnOut)
	if warnDoc.Diagnosis.Code != "http.status_503" || warnDoc.Diagnosis.Primary == "" {
		t.Fatalf("503 diagnosis %#v", warnDoc.Diagnosis)
	}
	if !strings.Contains(warnDoc.Diagnosis.Primary, "server error") {
		t.Fatalf("primary %q", warnDoc.Diagnosis.Primary)
	}
}

func TestRunJSONInsecure(t *testing.T) {
	t.Parallel()
	bad := startTLS(t, nil, "example.com", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	stdout, stderr, code := runBuffers(t, []string{"check", "--json", "--insecure", "--timeout", "5s", bad.url}, constructors{})
	if code != ExitWarning || stderr != "" {
		t.Fatalf("exit %d\n%s\n%s", code, stderr, stdout)
	}
	doc := decodeJSONDoc(t, stdout)
	if !doc.Options.Insecure || doc.Diagnosis.Code != "tls.insecure" {
		t.Fatalf("insecure %v code %s\n%s", doc.Options.Insecure, doc.Diagnosis.Code, doc.Diagnosis.Primary)
	}
	if strings.Contains(stdout, "WARNING:") {
		t.Fatal("human banner on stdout")
	}
}

func TestRunJSONInterrupt(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	ready := make(chan context.CancelFunc, 1)
	done := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- run([]string{"check", "--json", "--timeout", "15s", "--overall-timeout", "20s", srv.URL}, &stdout, &stderr, constructors{
			route: stubRoute,
			notify: func(parent context.Context) (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(parent)
				ready <- cancel
				return ctx, cancel
			},
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not see the request")
	}
	select {
	case cancel := <-ready:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("interrupt hook was not installed")
	}
	select {
	case code := <-done:
		if code != ExitInterrupted || stderr.Len() != 0 {
			t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr.String(), stdout.String())
		}
		doc := decodeJSONDoc(t, stdout.String())
		if !doc.Interrupted || doc.ExitCode != ExitInterrupted {
			t.Fatalf("interrupted %v exit %d", doc.Interrupted, doc.ExitCode)
		}
		if doc.Status != "INCOMPLETE" {
			t.Fatalf("status %s, want INCOMPLETE", doc.Status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check did not return after cancel")
	}
}

func TestRunJSONCanary(t *testing.T) {
	t.Parallel()
	canary := githubToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session="+canary)
		w.Header().Set("Location", "https://user:"+canary+"@example.com/next?token="+canary)
		w.Header().Set("Server", canary)
		w.Header().Set("X-Request-Id", r.Header.Get("Authorization"))
		w.Header().Set("X-Correlation-Id", r.Header.Get("Cookie"))
		w.Header().Set("X-Trace-Id", r.Header.Get("X-Api-Key"))
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("user", canary)
	u.Path = "/start"
	u.RawQuery = "token=" + url.QueryEscape(canary) + "&code=" + url.QueryEscape(canary) + "&page=1"
	args := []string{
		"check", "--json", "--timeout", "5s",
		"-H", "Authorization: Bearer " + canary,
		"-H", "Cookie: session=" + canary,
		"-H", "X-Api-Key: " + canary,
	}
	for _, show := range []bool{false, true} {
		runArgs := append([]string{}, args...)
		if show {
			runArgs = append(runArgs, "--show-query")
		}
		runArgs = append(runArgs, u.String())
		stdout, stderr, code := runBuffers(t, runArgs, constructors{})
		if code != ExitWarning {
			t.Fatalf("show=%v exit %d\n%s\n%s", show, code, stdout, stderr)
		}
		if strings.Contains(stdout, canary) || strings.Contains(stderr, canary) {
			t.Fatalf("show=%v leaked\nstdout:\n%s\nstderr:\n%s", show, stdout, stderr)
		}
		doc := decodeJSONDoc(t, stdout)
		if doc.Options.ShowQuery != show || !strings.Contains(stdout, "page=1") || !strings.Contains(stdout, redact.Placeholder) {
			t.Fatalf("show=%v options %#v", show, doc.Options)
		}
	}
}

func decodeJSONDoc(t *testing.T, raw string) report.Document {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc report.Document
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode: %v\n%s", err, raw)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout is not one document: %v\n%s", err, raw)
	}
	if strings.Contains(raw, "NETDIAG") {
		t.Fatalf("human report on stdout:\n%s", raw)
	}
	return doc
}

type nxResolver struct{}

func (nxResolver) Lookup(context.Context, string, dns.RRType) dns.Answer {
	return dns.Answer{Class: dns.ClassNXDOMAIN, RCode: "NXDOMAIN", Resolver: "fake"}
}

type tlsServer struct {
	url string
	pem []byte
}

func startTLS(t *testing.T, ip net.IP, host string, h http.Handler) tlsServer {
	t.Helper()
	bundle, err := certs.Issue(certs.Request{Host: host, IP: ip, Now: time.Now()})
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
	}
	srv := &http.Server{
		Handler:           h,
		TLSConfig:         cfg,
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(tls.NewListener(ln, cfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	return tlsServer{url: "https://" + ln.Addr().String() + "/", pem: bundle.RootPEM}
}

func stubRoute(context.Context) bool { return true }

func runBuffers(t *testing.T, args []string, ctor constructors) (string, string, int) {
	t.Helper()
	if ctor.route == nil {
		ctor.route = stubRoute
	}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, ctor)
	return stdout.String(), stderr.String(), code
}
