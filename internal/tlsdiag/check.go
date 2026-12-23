package tlsdiag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
)

const (
	// ReasonHTTP is why TLS is skipped for an http URL.
	ReasonHTTP = "target is http"
	// ReasonTCPFailed is why TLS is skipped when TCP failed.
	ReasonTCPFailed = "tcp failed"
	// ReasonTCPSkipped is why TLS is skipped when TCP was skipped.
	ReasonTCPSkipped = "tcp skipped"

	nextH2   = "h2"
	nextHTTP = "http/1.1"
)

// Options configures verification. A zero value uses the system trust store
// and the wall clock, and reports verification failures as FAIL.
type Options struct {
	// Insecure downgrades a verification failure to WARN. The chain is still verified.
	Insecure bool
	// Roots replaces the system trust store. Nil means the system pool.
	// An empty pool is "no trust store", not an untrusted certificate.
	Roots *x509.CertPool
	// Now is the clock for expiry and x509.Verify. Nil means time.Now.
	Now func() time.Time
}

// Check is the TLS phase. Run handshakes the TCP connection. Conn transfers it.
type Check struct {
	target   target.Target
	tcp      check.Result
	tcpCheck *tcp.Check
	insecure bool
	roots    *x509.CertPool
	nowFn    func() time.Time
	// trustFn replaces SystemCertPool when Roots is nil. Tests inject SystemRootsError.
	trustFn func() (*x509.CertPool, error)

	mu   sync.Mutex
	conn *tls.Conn
}

// New returns a TLS check. tcpCheck is the TCP phase that owns the socket.
// The caller bounds ctx by --timeout and the time left under --overall-timeout.
func New(tgt target.Target, tcpResult check.Result, tcpCheck *tcp.Check, opts Options) *Check {
	return &Check{
		target:   tgt,
		tcp:      tcpResult,
		tcpCheck: tcpCheck,
		insecure: opts.Insecure,
		roots:    opts.Roots,
		nowFn:    opts.Now,
	}
}

// Name returns the stable phase id.
func (c *Check) Name() string { return "tls" }

// Run handshakes every TCP connection. A failure is a Result, not a Go error.
// The result describes the best address, and Conn returns that connection.
// The TLS connection stays open until Conn or Close.
func (c *Check) Run(ctx context.Context) check.Result {
	if ctx == nil {
		ctx = context.Background()
	}
	start := c.now()
	res, conn, took := c.run(ctx)
	res.Duration = c.since(start)
	if took > 0 {
		// The phase is the handshake it describes, not the wait for other addresses.
		res.Duration = took
	}
	if conn != nil {
		c.store(conn)
	}
	return res
}

// Conn transfers the TLS connection. The caller must close it.
// A second call returns nil, and so does a run that did not handshake.
func (c *Check) Conn() *tls.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	conn := c.conn
	c.conn = nil
	return conn
}

// Close closes the TLS connection if Conn has not taken it.
func (c *Check) Close() error {
	conn := c.Conn()
	if conn == nil {
		return nil
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close tls connection: %w", err)
	}
	return nil
}

func (c *Check) store(conn *tls.Conn) {
	c.mu.Lock()
	old := c.conn
	c.conn = conn
	c.mu.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func (c *Check) run(ctx context.Context) (check.Result, *tls.Conn, time.Duration) {
	switch {
	case c.target.Scheme == target.SchemeHTTP:
		return skip(ReasonHTTP), nil, 0
	case c.tcp.Status == check.StatusFail:
		return skip(ReasonTCPFailed), nil, 0
	case c.tcp.Status == check.StatusSkip:
		return skip(ReasonTCPSkipped), nil, 0
	case c.tcp.Status != check.StatusPass && c.tcp.Status != check.StatusWarn:
		return failEarly("missing tcp result"), nil, 0
	}
	if c.tcpCheck == nil {
		return failEarly("tcp connection was not available"), nil, 0
	}
	conns, winner := c.tcpCheck.TakeAll()
	if winner < 0 {
		for _, ac := range conns {
			_ = ac.Conn.Close()
		}
		return failEarly("tcp connection was not available"), nil, 0
	}
	return c.handshakeAll(ctx, conns, winner)
}

func (c *Check) handshake(ctx context.Context, raw net.Conn) (check.Result, *tls.Conn) {
	return handshakeConn(ctx, raw, c.sni(), c.verifyName(), c.insecure, c.roots, c.trustFn, c.now())
}

// clientConfig completes the handshake without built-in verification.
// x509.Verify runs afterwards and is what sets Status.
func clientConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,             //nolint:gosec // G402: the handshake must finish so x509.Verify can inspect the chain
		MinVersion:         tls.VersionTLS10, //nolint:gosec // G402: TLS 1.0 is accepted so the report can warn about it
		NextProtos:         []string{nextH2, nextHTTP},
	}
}

func verifyChain(certs []*x509.Certificate, roots *x509.CertPool, dnsName string, now time.Time) error {
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		DNSName:       dnsName,
		Intermediates: intermediates,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := certs[0].Verify(opts); err != nil {
		return fmt.Errorf("verify certificate: %w", err)
	}
	return nil
}

func skip(reason string) check.Result {
	return check.Result{
		Name:    "tls",
		Code:    "tls.skipped",
		Summary: "skipped: " + reason,
		Status:  check.StatusSkip,
		Details: Details{Reason: reason},
	}
}

func failEarly(summary string) check.Result {
	return check.Result{
		Name:    "tls",
		Code:    "tls.failed",
		Summary: summary,
		Status:  check.StatusFail,
		Err:     errors.New(summary),
		Details: Details{},
	}
}

func (c *Check) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func (c *Check) since(start time.Time) time.Duration {
	d := c.now().Sub(start)
	if d < 0 {
		return 0
	}
	return d
}

func (c *Check) sni() string {
	if c.target.IPLiteral {
		return ""
	}
	return c.verifyName()
}

func (c *Check) verifyName() string {
	if c.target.IPLiteral {
		if c.target.IP == nil {
			return ""
		}
		return c.target.IP.String()
	}
	if c.target.ASCIIHost != "" {
		return c.target.ASCIIHost
	}
	return c.target.Host
}
