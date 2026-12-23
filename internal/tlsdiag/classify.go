package tlsdiag

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

const (
	// ClassValid means the chain verified and expiry is outside the warning window.
	ClassValid = "valid"
	// ClassExpiring means the chain verified and expiry is inside 30 days.
	ClassExpiring = "expiring"
	// ClassLegacy means the peer negotiated TLS 1.0 or 1.1.
	ClassLegacy = "legacy_protocol"
	// ClassExpired means a certificate is already outside its notAfter.
	ClassExpired = "expired"
	// ClassNotYetValid means a certificate is not yet inside its notBefore.
	ClassNotYetValid = "not_yet_valid"
	// ClassHostname means the leaf SANs do not match the target.
	ClassHostname = "hostname_mismatch"
	// ClassSelfSigned means the leaf signed itself and is not a trusted root.
	ClassSelfSigned = "self_signed"
	// ClassUntrusted means the chain does not end at a trusted root.
	ClassUntrusted = "untrusted"
	// ClassIncomplete means the leaf's issuer was not in the handshake.
	ClassIncomplete = "incomplete_chain"
	// ClassNoTrust means the trust store is missing or empty.
	ClassNoTrust = "no_trust_store"
	// ClassPlainHTTP means the peer did not send a TLS record.
	ClassPlainHTTP = "plain_http"
	// ClassProtocol means the peers could not agree on a TLS version.
	ClassProtocol = "protocol_version"
	// ClassNoCipher means the peers could not agree on a cipher suite.
	ClassNoCipher = "no_shared_cipher"
	// ClassAlert means the peer sent a TLS alert.
	ClassAlert = "alert"
	// ClassClosed means the peer closed the connection during the handshake.
	ClassClosed = "closed"
	// ClassTimeout means the handshake hit the context deadline or was cancelled.
	ClassTimeout = "timeout"
	// ClassNoCert means the handshake finished without a certificate.
	ClassNoCert = "no_certificate"
	// ClassOther means the failure did not match a more specific class.
	ClassOther = "other"

	expiryWindow = 30 * 24 * time.Hour
	// InsecureSummaryPrefix starts a summary when --insecure downgraded verification.
	// The HTTP phase looks for this prefix on a later hop, because the TLS row
	// describes only the original target.
	InsecureSummaryPrefix = "would fail without --insecure: "
	// Winsock codes a real connection returns. They are not syscall.ECONNRESET
	// and syscall.ECONNABORTED, which are invented values on Windows.
	wsaEConnAborted = syscall.Errno(10053)
	wsaEConnReset   = syscall.Errno(10054)
)

var errNoCert = errors.New("server sent no certificate")

// Cert is one certificate in handshake order, leaf first.
type Cert struct {
	// Subject is the certificate subject.
	Subject string `json:"subject"`
	// Issuer is the certificate issuer.
	Issuer string `json:"issuer"`
	// SANs are the DNS names, IP addresses, emails, and URIs on the certificate.
	SANs []string `json:"sans,omitempty"`
	// NotBefore is the start of the validity window, RFC3339.
	NotBefore string `json:"not_before"`
	// NotAfter is the end of the validity window, RFC3339.
	NotAfter string `json:"not_after"`
	// KeyType is the public key algorithm, such as ECDSA or RSA.
	KeyType string `json:"key_type"`
	// KeySize is the public key size in bits.
	KeySize int `json:"key_size"`
	// SignatureAlgorithm is the certificate signature algorithm.
	SignatureAlgorithm string `json:"signature_algorithm"`
	// FingerprintSHA256 is the lowercase hex SHA-256 of the raw certificate.
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	// AIA reports whether the certificate has an authority information access extension.
	AIA bool `json:"aia"`
}

// Details is the TLS Result.Details value.
type Details struct {
	// Protocol is the negotiated TLS version, such as "TLS 1.3".
	Protocol string `json:"protocol,omitempty"`
	// Cipher is the negotiated cipher suite name.
	Cipher string `json:"cipher,omitempty"`
	// ALPN is the negotiated application protocol.
	ALPN string `json:"alpn,omitempty"`
	// Certificates are the peer certificates, leaf first.
	Certificates []Cert `json:"certificates,omitempty"`
	// Class is the stable classification id.
	Class string `json:"class,omitempty"`
	// Insecure is set when --insecure downgraded a verification failure to a warning.
	Insecure bool `json:"insecure,omitempty"`
	// DaysToExpiry is days until the leaf notAfter, rounded down. Nil when there is no leaf.
	DaysToExpiry *int `json:"days_to_expiry,omitempty"`
	// Address is the host:port the other fields describe. HTTP uses it too.
	Address string `json:"address,omitempty"`
	// Addresses is one entry per handshake when more than one address connected.
	Addresses []AddressResult `json:"addresses,omitempty"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason,omitempty"`
}

type observation struct {
	version      uint16
	cipher       uint16
	alpn         string
	certs        []*x509.Certificate
	dnsName      string
	now          time.Time
	insecure     bool
	noTrust      bool
	handshakeErr error
	verifyErr    error
	rootsErr     error
}

func assemble(o *observation) check.Result {
	status, class, summary := o.classify()
	det := o.details(class)
	det.Insecure = o.insecure && status == check.StatusWarn && class != ClassExpiring && class != ClassLegacy
	if len(o.certs) > 0 && o.certs[0] != nil {
		days := daysLeft(o.now, o.certs[0].NotAfter)
		det.DaysToExpiry = &days
	}
	return check.Result{
		Name:    "tls",
		Code:    "tls." + class,
		Summary: summary,
		Status:  status,
		Details: det,
		Err:     o.cause(status, class, summary),
	}
}

func (o *observation) classify() (check.Status, string, string) {
	if o.handshakeErr != nil {
		class, summary := classifyHandshake(o.handshakeErr)
		return check.StatusFail, class, summary
	}
	if len(o.certs) == 0 || o.certs[0] == nil {
		return check.StatusFail, ClassNoCert, "server sent no certificate"
	}
	leaf := o.certs[0]
	if class, summary, ok := classifyLeaf(leaf, o.dnsName, o.now); ok {
		return o.finishVerify(class, summary)
	}
	if o.noTrust {
		return o.finishVerify(ClassNoTrust, "no trust store available")
	}
	if o.verifyErr != nil {
		class, summary := classifyVerify(o.verifyErr, leaf, o.certs, o.now)
		return o.finishVerify(class, summary)
	}
	return o.verified(leaf)
}

func (o *observation) finishVerify(class, summary string) (check.Status, string, string) {
	if o.insecure {
		return check.StatusWarn, class, InsecureSummaryPrefix + summary
	}
	return check.StatusFail, class, summary
}

func (o *observation) verified(leaf *x509.Certificate) (check.Status, string, string) {
	days := daysLeft(o.now, leaf.NotAfter)
	expiring := !leaf.NotAfter.After(o.now.Add(expiryWindow))
	legacy := o.version != 0 && o.version < tls.VersionTLS12
	switch {
	case expiring && legacy:
		return check.StatusWarn, ClassExpiring, fmt.Sprintf("%s; certificate expires in %dd", protocolWarning(o.version), days)
	case expiring:
		return check.StatusWarn, ClassExpiring, fmt.Sprintf("certificate expires in %dd", days)
	case legacy:
		return check.StatusWarn, ClassLegacy, protocolWarning(o.version)
	default:
		return check.StatusPass, ClassValid, fmt.Sprintf("certificate valid, expires in %dd", days)
	}
}

func (o *observation) cause(status check.Status, class, summary string) error {
	if status == check.StatusPass || class == ClassExpiring || class == ClassLegacy {
		return nil
	}
	switch {
	case o.handshakeErr != nil:
		return fmt.Errorf("%s: %w", summary, o.handshakeErr)
	case o.verifyErr != nil && class != ClassNoTrust:
		return fmt.Errorf("%s: %w", summary, o.verifyErr)
	case o.rootsErr != nil && class == ClassNoTrust:
		return fmt.Errorf("%s: %w", summary, o.rootsErr)
	default:
		return errors.New(summary)
	}
}

func (o *observation) details(class string) Details {
	det := Details{
		Protocol:     protocolName(o.version),
		ALPN:         o.alpn,
		Certificates: certInfos(o.certs),
		Class:        class,
	}
	if o.cipher != 0 {
		det.Cipher = tls.CipherSuiteName(o.cipher)
	}
	return det
}

func classifyLeaf(leaf *x509.Certificate, dnsName string, now time.Time) (string, string, bool) {
	if leaf == nil {
		return "", "", false
	}
	if now.Before(leaf.NotBefore) {
		return ClassNotYetValid, "certificate not yet valid; check the local clock", true
	}
	if now.After(leaf.NotAfter) {
		return ClassExpired, "certificate expired; check the local clock", true
	}
	if dnsName != "" {
		if err := leaf.VerifyHostname(dnsName); err != nil {
			return ClassHostname, hostnameSummary(leaf), true
		}
	}
	return "", "", false
}

func classifyVerify(err error, leaf *x509.Certificate, sent []*x509.Certificate, now time.Time) (string, string) {
	var rootsErr x509.SystemRootsError
	if errors.As(err, &rootsErr) {
		return ClassNoTrust, "no trust store available"
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		cert := invalid.Cert
		if cert == nil {
			cert = leaf
		}
		if cert != nil && now.Before(cert.NotBefore) {
			return ClassNotYetValid, "certificate not yet valid; check the local clock"
		}
		return ClassExpired, "certificate expired; check the local clock"
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		cert := leaf
		if hostErr.Certificate != nil {
			cert = hostErr.Certificate
		}
		return ClassHostname, hostnameSummary(cert)
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return classifyUnknown(leaf, sent)
	}
	return ClassOther, "certificate verification failed"
}

func classifyUnknown(leaf *x509.Certificate, sent []*x509.Certificate) (string, string) {
	if isSelfSigned(leaf) {
		return ClassSelfSigned, "self-signed certificate"
	}
	if !issuerSent(leaf, sent) {
		return ClassIncomplete, incompleteSummary(leaf)
	}
	return ClassUntrusted, "certificate signed by an untrusted root"
}

func classifyHandshake(err error) (string, string) {
	if err == nil {
		return ClassOther, "handshake failed"
	}
	if errors.Is(err, errNoCert) {
		return ClassNoCert, "server sent no certificate"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ClassTimeout, "handshake timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ClassTimeout, "handshake timed out"
	}
	var rec tls.RecordHeaderError
	if errors.As(err, &rec) {
		return ClassPlainHTTP, "plain HTTP on a TLS port"
	}
	if msg, ok := remoteAlert(err); ok {
		return classifyAlert(msg)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || isReset(err) {
		return ClassClosed, "peer closed the connection during the handshake"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "no cipher suite"):
		return ClassNoCipher, "no shared cipher suite"
	case strings.Contains(msg, "protocol version"), strings.Contains(msg, "no mutually supported protocol"):
		return ClassProtocol, "protocol version not supported"
	default:
		return ClassOther, "handshake failed"
	}
}

func classifyAlert(msg string) (string, string) {
	switch {
	case strings.Contains(msg, "protocol version"):
		return ClassProtocol, "protocol version not supported"
	case strings.Contains(msg, "handshake failure"), strings.Contains(msg, "insufficient security"):
		return ClassNoCipher, "no shared cipher suite"
	default:
		return ClassAlert, "server alert: " + msg
	}
}

func remoteAlert(err error) (string, bool) {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" && op.Err != nil {
		return op.Err.Error(), true
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return alert.Error(), true
	}
	return "", false
}

// isReset reports that the peer tore the connection down. A read sees a reset.
// A write that loses the race with the reset sees a broken pipe or an abort.
func isReset(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.ECONNRESET, syscall.EPIPE, syscall.ECONNABORTED, wsaEConnReset, wsaEConnAborted:
		return true
	default:
		return false
	}
}

func hostnameSummary(leaf *x509.Certificate) string {
	names := sanList(leaf)
	if len(names) == 0 {
		return "hostname mismatch; certificate has no subject alternative names"
	}
	return "hostname mismatch; certificate is valid for " + strings.Join(names, ", ")
}

func incompleteSummary(leaf *x509.Certificate) string {
	s := "incomplete chain: server likely omits the intermediate"
	if aiaPresent(leaf) {
		s += "; AIA is present"
	}
	return s
}

func isSelfSigned(cert *x509.Certificate) bool {
	if cert == nil || !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func issuerSent(leaf *x509.Certificate, sent []*x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	for _, cert := range sent {
		if cert == nil || cert == leaf || bytes.Equal(cert.Raw, leaf.Raw) {
			continue
		}
		if bytes.Equal(cert.RawSubject, leaf.RawIssuer) {
			return true
		}
	}
	return false
}

func aiaPresent(cert *x509.Certificate) bool {
	return cert != nil && (len(cert.IssuingCertificateURL) > 0 || len(cert.OCSPServer) > 0)
}

func protocolWarning(version uint16) string {
	return "server negotiated " + protocolName(version)
}

func protocolName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case 0:
		return ""
	default:
		return fmt.Sprintf("TLS 0x%04x", version)
	}
}

func daysLeft(now, notAfter time.Time) int {
	d := notAfter.Sub(now)
	if d <= 0 {
		return 0
	}
	return int(d / (24 * time.Hour))
}

func certInfos(certs []*x509.Certificate) []Cert {
	if len(certs) == 0 {
		return nil
	}
	out := make([]Cert, 0, len(certs))
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		out = append(out, Cert{
			Subject:            cert.Subject.String(),
			Issuer:             cert.Issuer.String(),
			SANs:               sanList(cert),
			NotBefore:          cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:           cert.NotAfter.UTC().Format(time.RFC3339),
			KeyType:            cert.PublicKeyAlgorithm.String(),
			KeySize:            keySize(cert.PublicKey),
			SignatureAlgorithm: cert.SignatureAlgorithm.String(),
			FingerprintSHA256:  hex.EncodeToString(sum[:]),
			AIA:                aiaPresent(cert),
		})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanList(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	out := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses)+len(cert.URIs))
	out = append(out, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		if ip != nil {
			out = append(out, ip.String())
		}
	}
	out = append(out, cert.EmailAddresses...)
	for _, uri := range cert.URIs {
		if uri != nil {
			out = append(out, uri.String())
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func keySize(pub crypto.PublicKey) int {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return 0
		}
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return 0
		}
		return k.Params().BitSize
	case ed25519.PublicKey:
		return ed25519.PublicKeySize * 8
	default:
		return 0
	}
}
