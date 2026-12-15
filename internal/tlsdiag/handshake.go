package tlsdiag

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

// HandshakeConn handshakes raw and verifies the peer with the same policy as Check.
// Verification always runs. Insecure downgrades a verification failure to a warning
// and still returns the connection. A handshake that does not complete, or a
// verification failure without Insecure, closes the socket.
// note is the warning summary when the outcome would be WARN, and empty on PASS.
// serverName is the SNI value. dnsName is the name x509.Verify checks. An IP
// literal uses an empty serverName and the IP as dnsName.
func HandshakeConn(ctx context.Context, raw net.Conn, serverName, dnsName string, opts Options) (*tls.Conn, string, error) {
	if raw == nil {
		return nil, "", errors.New("missing connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	res, conn := handshakeConn(ctx, raw, serverName, dnsName, opts.Insecure, opts.Roots, nil, now)
	switch res.Status {
	case check.StatusPass:
		return conn, "", nil
	case check.StatusWarn:
		return conn, res.Summary, nil
	default:
		if conn != nil {
			_ = conn.Close()
		}
		if res.Err != nil {
			return nil, "", res.Err
		}
		return nil, "", errors.New(res.Summary)
	}
}

func handshakeConn(ctx context.Context, raw net.Conn, serverName, dnsName string, insecure bool, roots *x509.CertPool, trustFn func() (*x509.CertPool, error), now time.Time) (check.Result, *tls.Conn) {
	o := &observation{
		dnsName:  dnsName,
		now:      now,
		insecure: insecure,
	}
	tlsConn := tls.Client(raw, clientConfig(serverName))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		o.handshakeErr = err
		return assemble(o), tlsConn
	}
	state := tlsConn.ConnectionState()
	o.version = state.Version
	o.cipher = state.CipherSuite
	o.alpn = state.NegotiatedProtocol
	o.certs = state.PeerCertificates
	if !state.HandshakeComplete || len(o.certs) == 0 {
		o.handshakeErr = errNoCert
		return assemble(o), tlsConn
	}
	pool, err := loadPool(roots, trustFn)
	if err != nil || poolEmpty(pool) {
		o.noTrust = true
		o.rootsErr = err
		return assemble(o), tlsConn
	}
	o.verifyErr = verifyChain(o.certs, pool, o.dnsName, o.now)
	return assemble(o), tlsConn
}
