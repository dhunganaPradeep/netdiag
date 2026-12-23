package tlsdiag

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/testserver/certs"
)

func TestExpiryBoundary(t *testing.T) {
	t.Parallel()
	leaf := mustIssue(t, certs.KindValid).Leaf
	atWindow := leaf.NotAfter.Add(-expiryWindow)
	got := assemble(&observation{
		version: tls.VersionTLS13,
		cipher:  tls.TLS_AES_128_GCM_SHA256,
		certs:   []*x509.Certificate{leaf},
		now:     atWindow,
	})
	if got.Status != check.StatusWarn || got.Summary != "certificate expires in 30d" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	justOutside := assemble(&observation{
		version: tls.VersionTLS13,
		cipher:  tls.TLS_AES_128_GCM_SHA256,
		certs:   []*x509.Certificate{leaf},
		now:     atWindow.Add(-time.Nanosecond),
	})
	if justOutside.Status != check.StatusPass || justOutside.Summary != "certificate valid, expires in 30d" {
		t.Fatalf("%s %q", justOutside.Status, justOutside.Summary)
	}
}

func TestLegacyAndExpiring(t *testing.T) {
	t.Parallel()
	leaf := mustIssue(t, certs.KindExpiring).Leaf
	got := assemble(&observation{
		version: tls.VersionTLS10,
		cipher:  tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		certs:   []*x509.Certificate{leaf},
		dnsName: "example.com",
		now:     fixedNow,
	})
	if got.Status != check.StatusWarn || got.Summary != "server negotiated TLS 1.0; certificate expires in 10d" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	det := detOf(t, got)
	if det.Class != ClassExpiring || det.Protocol != "TLS 1.0" {
		t.Fatalf("%+v", det)
	}
}

func TestClassifyReset(t *testing.T) {
	t.Parallel()
	cases := []error{
		&net.OpError{Op: "read", Err: syscall.ECONNRESET},
		&net.OpError{Op: "read", Err: syscall.Errno(10054)},
		&net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)},
		&net.OpError{Op: "write", Err: syscall.ECONNABORTED},
		&net.OpError{Op: "write", Err: syscall.Errno(10053)},
	}
	for _, err := range cases {
		class, summary := classifyHandshake(err)
		if class != ClassClosed || summary != "peer closed the connection during the handshake" {
			t.Fatalf("%s %q for %v", class, summary, err)
		}
	}
	class, summary := classifyHandshake(tls.AlertError(80))
	if class != ClassAlert || summary != "server alert: tls: internal error" {
		t.Fatalf("%s %q", class, summary)
	}
	class, summary = classifyHandshake(tls.AlertError(70))
	if class != ClassProtocol || summary != "protocol version not supported" {
		t.Fatalf("%s %q", class, summary)
	}
}
