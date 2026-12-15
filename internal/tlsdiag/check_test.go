package tlsdiag

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/testserver/certs"
)

var fixedNow = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func TestBadCertificateIsFail(t *testing.T) {
	t.Parallel()
	cases := []certCase{
		{
			name: "expired", kind: certs.KindExpired, roots: "own", class: ClassExpired, nCert: 2,
			summary: "certificate expired; check the local clock",
		},
		{
			name: "not yet valid", kind: certs.KindNotYetValid, roots: "own", class: ClassNotYetValid, nCert: 2,
			summary: "certificate not yet valid; check the local clock",
		},
		{
			name: "hostname", kind: certs.KindWrongHost, roots: "own", class: ClassHostname, nCert: 2,
			summary: "hostname mismatch; certificate is valid for other.example, www.other.example",
		},
		{
			name: "self-signed", kind: certs.KindSelfSigned, roots: "other", class: ClassSelfSigned, nCert: 1,
			summary: "self-signed certificate",
		},
		{
			name: "untrusted", kind: certs.KindValid, roots: "other", class: ClassUntrusted, nCert: 2,
			summary: "certificate signed by an untrusted root",
		},
		{
			name: "incomplete", kind: certs.KindMissingIntermediate, roots: "own", class: ClassIncomplete, nCert: 1, aia: true,
			summary: "incomplete chain: server likely omits the intermediate; AIA is present",
		},
		{
			name: "no trust", kind: certs.KindValid, roots: "empty", class: ClassNoTrust, nCert: 2,
			summary: "no trust store available",
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := handshakeCert(t, tt, false)
			if got.Status != check.StatusFail {
				t.Fatalf("status %s, want FAIL (%s)", got.Status, got.Summary)
			}
			assertCert(t, got, tt)
			if strings.Contains(got.Summary, "untrusted") && tt.class == ClassNoTrust {
				t.Fatalf("empty trust store reported as untrusted: %s", got.Summary)
			}
		})
		t.Run(tt.name+" insecure", func(t *testing.T) {
			t.Parallel()
			got := handshakeCert(t, tt, true)
			if got.Status != check.StatusWarn {
				t.Fatalf("status %s, want WARN (%s)", got.Status, got.Summary)
			}
			want := tt
			want.summary = InsecureSummaryPrefix + tt.summary
			assertCert(t, got, want)
			if got.Err == nil {
				t.Fatal("expected phase error")
			}
		})
	}
}

func TestValidCertificate(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	sni := &atomic.Value{}
	got, tlsCheck, tcpCheck := handshake(t, "https://example.com/v1", check.StatusPass, Options{
		Roots: b.Roots,
		Now:   frozen,
	}, tlsPeer(b.Server, nil, sni))
	if got.Status != check.StatusPass || got.Summary != "certificate valid, expires in 61d" || got.Err != nil {
		t.Fatalf("%s %q err %v", got.Status, got.Summary, got.Err)
	}
	if got.Duration != 0 {
		t.Fatalf("duration %s, want frozen clock", got.Duration)
	}
	det := detOf(t, got)
	if det.Class != ClassValid || det.Protocol != "TLS 1.3" || det.ALPN != "h2" || det.Cipher == "" {
		t.Fatalf("details %+v", det)
	}
	if len(det.Certificates) != 2 {
		t.Fatalf("certs %d", len(det.Certificates))
	}
	leaf := det.Certificates[0]
	if leaf.KeyType != "ECDSA" || leaf.KeySize != 256 || leaf.SignatureAlgorithm != "ECDSA-SHA256" || leaf.AIA {
		t.Fatalf("leaf %+v", leaf)
	}
	if leaf.Subject != "CN=example.com" || !strings.Contains(leaf.Issuer, "Test Intermediate") {
		t.Fatalf("names subject %s issuer %s", leaf.Subject, leaf.Issuer)
	}
	sum := sha256.Sum256(b.Leaf.Raw)
	if leaf.FingerprintSHA256 != hex.EncodeToString(sum[:]) || leaf.NotAfter == "" || len(leaf.SANs) != 1 || leaf.SANs[0] != "example.com" {
		t.Fatalf("leaf %+v", leaf)
	}
	raw, err := json.Marshal(det)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "BEGIN") || strings.Contains(text, "PRIVATE") {
		t.Fatalf("details leaked pem: %s", text)
	}
	if name, _ := sni.Load().(string); name != "example.com" {
		t.Fatalf("sni %q", name)
	}
	if tcpCheck.Conn() != nil {
		t.Fatal("tcp still holds the socket")
	}
	transferred := tlsCheck.Conn()
	if transferred == nil {
		t.Fatal("nil transfer")
	}
	if tlsCheck.Conn() != nil {
		t.Fatal("second Conn")
	}
	_ = transferred.Close()
}

func TestExpiringCertificate(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindExpiring)
	got, _, _ := handshake(t, "https://example.com/v1", check.StatusPass, Options{Roots: b.Roots, Now: frozen}, tlsPeer(b.Server, nil, nil))
	if got.Status != check.StatusWarn || got.Summary != "certificate expires in 10d" || got.Err != nil {
		t.Fatalf("%s %q err %v", got.Status, got.Summary, got.Err)
	}
	if detOf(t, got).Class != ClassExpiring {
		t.Fatalf("class %s", detOf(t, got).Class)
	}
	got, _, _ = handshake(t, "https://example.com/v1", check.StatusPass, Options{Roots: b.Roots, Now: frozen, Insecure: true}, tlsPeer(b.Server, nil, nil))
	if got.Status != check.StatusWarn || got.Summary != "certificate expires in 10d" {
		t.Fatalf("insecure changed expiry: %s %q", got.Status, got.Summary)
	}
}

func TestInsecureKeepsValidPass(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	got, _, _ := handshake(t, "https://example.com/v1", check.StatusPass, Options{Roots: b.Roots, Now: frozen, Insecure: true}, tlsPeer(b.Server, nil, nil))
	if got.Status != check.StatusPass || got.Summary != "certificate valid, expires in 61d" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
}

func TestTCPWarnStillHandshakes(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	got, _, tcpCheck := handshake(t, "https://example.com/v1", check.StatusWarn, Options{Roots: b.Roots, Now: frozen}, tlsPeer(b.Server, nil, nil))
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if tcpCheck.Conn() != nil {
		t.Fatal("winner was not taken")
	}
}

func TestLegacyProtocol(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	cfg := &tls.Config{ //nolint:gosec // G402: fixture that negotiates TLS 1.0 so the warning can be asserted
		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS10,
	}
	got, _, _ := handshake(t, "https://example.com/v1", check.StatusPass, Options{Roots: b.Roots, Now: frozen}, tlsPeer(b.Server, cfg, nil))
	if got.Status != check.StatusWarn || got.Summary != "server negotiated TLS 1.0" || got.Err != nil {
		t.Fatalf("%s %q err %v", got.Status, got.Summary, got.Err)
	}
	det := detOf(t, got)
	if det.Class != ClassLegacy || det.Protocol != "TLS 1.0" {
		t.Fatalf("details %+v", det)
	}
}

func TestCACertFile(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	path := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(path, b.RootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := LoadCAs(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _, _ := handshake(t, "https://example.com/v1", check.StatusPass, Options{Roots: pool, Now: frozen}, tlsPeer(b.Server, nil, nil))
	if got.Status != check.StatusPass || got.Summary != "certificate valid, expires in 61d" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
}

func TestSystemRootsError(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	client, server := net.Pipe()
	done := startPeer(t, server, tlsPeer(b.Server, nil, nil))
	tcpCheck, tcpRes := connectTCP(t, "https://example.com/v1", client)
	c := New(mustParse(t, "https://example.com/v1"), tcpRes, tcpCheck, Options{Now: frozen})
	c.trustFn = func() (*x509.CertPool, error) {
		return nil, x509.SystemRootsError{}
	}
	got := c.Run(context.Background())
	t.Cleanup(func() {
		_ = c.Close()
		_ = server.Close()
		<-done
	})
	if got.Status != check.StatusFail || got.Summary != "no trust store available" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if strings.Contains(got.Summary, "untrusted") {
		t.Fatal(got.Summary)
	}
	if !errors.As(got.Err, new(x509.SystemRootsError)) {
		t.Fatalf("err %v", got.Err)
	}
	if detOf(t, got).Class != ClassNoTrust {
		t.Fatalf("class %s", detOf(t, got).Class)
	}
}

func TestHandshakeFailures(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	cases := []struct {
		name     string
		peer     func(net.Conn)
		class    string
		summary  string
		insecure bool
		expired  bool
	}{
		{
			name: "plain http", class: ClassPlainHTTP, summary: "plain HTTP on a TLS port",
			peer: bytesPeer([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")),
		},
		{
			name: "protocol version", class: ClassProtocol, summary: "protocol version not supported",
			peer: alertPeer(70),
		},
		{
			name: "no shared cipher", class: ClassNoCipher, summary: "no shared cipher suite",
			peer: tlsPeer(b.Server, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, //nolint:gosec // G402: fixture cipher the client will not offer
			}, nil),
		},
		{
			name: "server alert", class: ClassAlert, summary: "server alert: tls: internal error",
			peer: alertPeer(80),
		},
		{
			name: "eof", class: ClassClosed, summary: "peer closed the connection during the handshake",
			peer: bytesPeer(nil),
		},
		{
			name: "timeout", class: ClassTimeout, summary: "handshake timed out",
			peer: func(conn net.Conn) {
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
			},
			expired: true,
		},
		{
			name: "cipher stays fail when insecure", class: ClassNoCipher, summary: "no shared cipher suite", insecure: true,
			peer: tlsPeer(b.Server, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, //nolint:gosec // G402: fixture cipher the client will not offer
			}, nil),
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ctx context.Context
			var cancel context.CancelFunc
			if tt.expired {
				ctx, cancel = context.WithDeadline(context.Background(), time.Unix(0, 0))
			} else {
				ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
			}
			t.Cleanup(cancel)
			got := handshakeCtx(ctx, t, "https://example.com/v1", check.StatusPass, Options{
				Roots: b.Roots, Now: frozen, Insecure: tt.insecure,
			}, tt.peer)
			if got.Status != check.StatusFail || got.Summary != tt.summary {
				t.Fatalf("%s %q, want FAIL %q", got.Status, got.Summary, tt.summary)
			}
			if detOf(t, got).Class != tt.class {
				t.Fatalf("class %s", detOf(t, got).Class)
			}
			if strings.Contains(got.Summary, InsecureSummaryPrefix) {
				t.Fatal(got.Summary)
			}
		})
	}
}

func TestSkip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     string
		status  check.Status
		summary string
		reason  string
	}{
		{name: "http", raw: "http://example.com/a", status: check.StatusPass, summary: "skipped: target is http", reason: ReasonHTTP},
		{name: "tcp fail", raw: "https://example.com/v1", status: check.StatusFail, summary: "skipped: tcp failed", reason: ReasonTCPFailed},
		{name: "tcp skip", raw: "https://example.com/v1", status: check.StatusSkip, summary: "skipped: tcp skipped", reason: ReasonTCPSkipped},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _, tcpCheck := handshake(t, tt.raw, tt.status, Options{Now: frozen}, nil)
			if got.Status != check.StatusSkip || got.Summary != tt.summary || got.Err != nil {
				t.Fatalf("%s %q err %v", got.Status, got.Summary, got.Err)
			}
			if detOf(t, got).Reason != tt.reason {
				t.Fatalf("reason %s", detOf(t, got).Reason)
			}
			if tcpCheck.Conn() == nil {
				t.Fatal("skip took the tcp socket")
			}
		})
	}
}

func TestMissingConnection(t *testing.T) {
	t.Parallel()
	c := New(mustParse(t, "https://example.com/v1"), check.Result{Name: "tcp", Status: check.StatusPass}, nil, Options{Now: frozen})
	got := c.Run(context.Background())
	if got.Status != check.StatusFail || got.Summary != "tcp connection was not available" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	empty := New(mustParse(t, "https://example.com/v1"), check.Result{}, &tcp.Check{}, Options{Now: frozen})
	got = empty.Run(context.Background())
	if got.Status != check.StatusFail || got.Summary != "missing tcp result" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
}

func TestConnTransfer(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	spy := &closeSpy{}
	client, server := net.Pipe()
	spy.Conn = client
	done := startPeer(t, server, tlsPeer(b.Server, nil, nil))
	tcpCheck, tcpRes := connectTCP(t, "https://example.com/v1", spy)
	c := New(mustParse(t, "https://example.com/v1"), tcpRes, tcpCheck, Options{Roots: b.Roots, Now: frozen})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := c.Run(ctx)
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if spy.closed.Load() {
		t.Fatal("handshake closed the socket")
	}
	transferred := c.Conn()
	if transferred == nil {
		t.Fatal("nil transfer")
	}
	if c.Conn() != nil {
		t.Fatal("second Conn")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if spy.closed.Load() {
		t.Fatal("Close after transfer closed the socket")
	}
	_ = transferred.Close()
	if !spy.closed.Load() {
		t.Fatal("transferred conn did not close")
	}
}

func TestCloseBeforeTransfer(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	spy := &closeSpy{}
	client, server := net.Pipe()
	spy.Conn = client
	done := startPeer(t, server, tlsPeer(b.Server, nil, nil))
	tcpCheck, tcpRes := connectTCP(t, "https://example.com/v1", spy)
	c := New(mustParse(t, "https://example.com/v1"), tcpRes, tcpCheck, Options{Roots: b.Roots, Now: frozen})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if got := c.Run(ctx); got.Status != check.StatusPass {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	_ = c.Close()
	if !spy.closed.Load() {
		t.Fatal("Close did not close the socket")
	}
	if c.Conn() != nil {
		t.Fatal("Conn after Close")
	}
}

func TestIPLiteral(t *testing.T) {
	t.Parallel()
	ip := net.ParseIP("192.0.2.10")
	b, err := certs.Issue(certs.Request{Kind: certs.KindValid, IP: ip, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	sni := &atomic.Value{}
	got, _, _ := handshake(t, "https://192.0.2.10/health", check.StatusPass, Options{Roots: b.Roots, Now: frozen}, tlsPeer(b.Server, nil, sni))
	if got.Status != check.StatusPass {
		t.Fatalf("%s %q err %v", got.Status, got.Summary, got.Err)
	}
	if name, ok := sni.Load().(string); !ok || name != "" {
		t.Fatalf("sni %q", name)
	}
	leaf := detOf(t, got).Certificates[0]
	if len(leaf.SANs) != 1 || leaf.SANs[0] != "192.0.2.10" {
		t.Fatalf("sans %v", leaf.SANs)
	}
}

type certCase struct {
	name    string
	kind    string
	roots   string
	summary string
	class   string
	nCert   int
	aia     bool
}

func handshakeCert(t *testing.T, tt certCase, insecure bool) check.Result {
	t.Helper()
	own := mustIssue(t, tt.kind)
	pool := own.Roots
	switch tt.roots {
	case "other":
		pool = mustIssue(t, certs.KindValid).Roots
	case "empty":
		pool = x509.NewCertPool()
	}
	got, tlsCheck, tcpCheck := handshake(t, "https://example.com/v1", check.StatusPass, Options{
		Roots: pool, Now: frozen, Insecure: insecure,
	}, tlsPeer(own.Server, nil, nil))
	if tcpCheck.Conn() != nil {
		t.Fatal("tcp still holds the socket")
	}
	conn := tlsCheck.Conn()
	if conn == nil {
		t.Fatal("tls did not keep the connection")
	}
	_ = conn.Close()
	return got
}

func assertCert(t *testing.T, got check.Result, tt certCase) {
	t.Helper()
	if got.Summary != tt.summary {
		t.Fatalf("summary %q, want %q", got.Summary, tt.summary)
	}
	det := detOf(t, got)
	if det.Class != tt.class {
		t.Fatalf("class %s, want %s", det.Class, tt.class)
	}
	if len(det.Certificates) != tt.nCert {
		t.Fatalf("certs %d, want %d", len(det.Certificates), tt.nCert)
	}
	if tt.aia && (len(det.Certificates) == 0 || !det.Certificates[0].AIA) {
		t.Fatal("expected AIA on the leaf")
	}
	if got.Err == nil {
		t.Fatal("expected phase error")
	}
}

func handshake(t *testing.T, raw string, status check.Status, opts Options, peer func(net.Conn)) (check.Result, *Check, *tcp.Check) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	res, c, tcpCheck := startHandshake(ctx, t, raw, status, opts, peer)
	t.Cleanup(func() { _ = c.Close() })
	return res, c, tcpCheck
}

func handshakeCtx(ctx context.Context, t *testing.T, raw string, status check.Status, opts Options, peer func(net.Conn)) check.Result {
	t.Helper()
	res, c, _ := startHandshake(ctx, t, raw, status, opts, peer)
	t.Cleanup(func() { _ = c.Close() })
	return res
}

func startHandshake(ctx context.Context, t *testing.T, raw string, status check.Status, opts Options, peer func(net.Conn)) (check.Result, *Check, *tcp.Check) {
	t.Helper()
	client, server := net.Pipe()
	done := startPeer(t, server, peer)
	tcpCheck, tcpRes := connectTCP(t, raw, client)
	if status != "" {
		tcpRes.Status = status
	}
	c := New(mustParse(t, raw), tcpRes, tcpCheck, opts)
	got := c.Run(ctx)
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	return got, c, tcpCheck
}

func startPeer(t *testing.T, conn net.Conn, peer func(net.Conn)) <-chan struct{} {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if peer != nil {
			peer(conn)
		}
		_ = conn.Close()
	}()
	return done
}

func connectTCP(t *testing.T, raw string, conn net.Conn) (*tcp.Check, check.Result) {
	t.Helper()
	tgt := mustParse(t, raw)
	d := &onceDialer{conn: conn}
	c := tcp.New(tgt, dnsFor(tgt), d)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := c.Run(ctx)
	if res.Status != check.StatusPass || d.n != 1 {
		t.Fatalf("tcp %s %q dials %d err %v", res.Status, res.Summary, d.n, res.Err)
	}
	return c, res
}

func tlsPeer(cert tls.Certificate, base *tls.Config, sni *atomic.Value) func(net.Conn) {
	return func(conn net.Conn) {
		cfg := &tls.Config{}
		if base != nil {
			cfg = base.Clone()
		}
		cfg.Certificates = []tls.Certificate{cert}
		if len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		if sni != nil {
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				sni.Store(hello.ServerName)
				return nil, nil
			}
		}
		srv := tls.Server(conn, cfg)
		if err := srv.HandshakeContext(context.Background()); err != nil {
			return
		}
		// Read so the client's closeNotify is not stuck on a pipe with no reader.
		buf := make([]byte, 32)
		_, _ = srv.Read(buf)
	}
}

func alertPeer(desc byte) func(net.Conn) {
	return bytesPeer([]byte{21, 3, 3, 0, 2, 2, desc})
}

func bytesPeer(payload []byte) func(net.Conn) {
	return func(conn net.Conn) {
		buf := make([]byte, 8192)
		_, _ = conn.Read(buf)
		if len(payload) > 0 {
			_, _ = conn.Write(payload)
		}
		_ = conn.Close()
	}
}

func frozen() time.Time { return fixedNow }

func mustIssue(t *testing.T, kind string) certs.Bundle {
	t.Helper()
	b, err := certs.Issue(certs.Request{Kind: kind, Host: "example.com", Now: fixedNow})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return b
}

func mustParse(t *testing.T, raw string) target.Target {
	t.Helper()
	tgt, err := target.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return tgt
}

func dnsFor(tgt target.Target) check.Result {
	if tgt.IPLiteral {
		return check.Result{
			Name:    "dns",
			Status:  check.StatusSkip,
			Details: dns.Details{Reason: dns.ReasonIPLiteral, CNAMEChain: []string{}, Queries: []dns.Query{}},
		}
	}
	return check.Result{
		Name:   "dns",
		Status: check.StatusPass,
		Details: dns.Details{
			Addresses:  dns.Addresses{V4: []dns.Address{{IP: "192.0.2.10"}}},
			CNAMEChain: []string{},
			Queries:    []dns.Query{},
		},
	}
}

func detOf(t *testing.T, res check.Result) Details {
	t.Helper()
	d, ok := res.Details.(Details)
	if !ok {
		t.Fatalf("details %T", res.Details)
	}
	return d
}

type onceDialer struct {
	mu   sync.Mutex
	conn net.Conn
	n    int
}

func (d *onceDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.n++
	c := d.conn
	d.conn = nil
	if c == nil {
		return nil, errors.New("no connection")
	}
	return c, nil
}

type closeSpy struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeSpy) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}
