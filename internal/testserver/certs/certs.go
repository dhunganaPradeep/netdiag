// Package certs builds in-memory certificate chains for tests and the demo.
// Keys are ECDSA P-256. The clock is an argument, so expiry cases do not sleep.
package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"time"
)

const (
	// KindValid is a leaf signed by an intermediate, valid for 61 days.
	KindValid = "valid"
	// KindExpiring is valid and expires in 10 days.
	KindExpiring = "expiring"
	// KindExpired is a leaf whose notAfter is an hour before the clock.
	KindExpired = "expired"
	// KindNotYetValid is a leaf whose notBefore is a day after the clock.
	KindNotYetValid = "not_yet_valid"
	// KindSelfSigned is a leaf that signed itself.
	KindSelfSigned = "self_signed"
	// KindWrongHost is a valid chain whose SANs are other.example and www.other.example.
	KindWrongHost = "wrong_host"
	// KindMissingIntermediate is a leaf signed by an intermediate that is left off the handshake.
	KindMissingIntermediate = "missing_intermediate"

	// WrongHost is the first SAN on a KindWrongHost leaf.
	WrongHost = "other.example"
	// WrongHostAlias is the second SAN on a KindWrongHost leaf.
	WrongHostAlias = "www.other.example"

	// AIAURL is the caIssuers URL set on a KindMissingIntermediate leaf.
	AIAURL = "http://ca.example/intermediate.crt"
)

// Request is the chain to build. Now is required.
type Request struct {
	// Kind selects the fault. Empty means KindValid.
	Kind string
	// Host is the DNS SAN. KindWrongHost ignores it.
	Host string
	// IP, when set, is the IP SAN and Host is omitted.
	IP net.IP
	// Now is the clock expiry is measured from.
	Now time.Time
	// SubjectCN overrides the leaf common name. The DNS SAN stays Host.
	SubjectCN string
}

// Authority is a CA generated at runtime. Leaves share its root.
type Authority struct {
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	inter    *x509.Certificate
	interKey *ecdsa.PrivateKey
	rootPEM  []byte
}

// NewAuthority builds a root and an intermediate. now is required.
func NewAuthority(now time.Time) (Authority, error) {
	if now.IsZero() {
		return Authority{}, errors.New("issue certificate: clock is required")
	}
	parents, err := caPair(now)
	if err != nil {
		return Authority{}, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parents[0].cert.Raw})
	return Authority{
		root:     parents[0].cert,
		rootKey:  parents[0].key,
		inter:    parents[1].cert,
		interKey: parents[1].key,
		rootPEM:  pemBytes,
	}, nil
}

// RootPEM is the PEM-encoded root. Callers pass it to --cacert.
func (a Authority) RootPEM() []byte {
	return append([]byte(nil), a.rootPEM...)
}

// Issue signs a leaf with this authority. KindSelfSigned ignores the authority.
func (a Authority) Issue(req Request) (Bundle, error) {
	if a.inter == nil && req.Kind != KindSelfSigned {
		return Bundle{}, errors.New("issue certificate: authority is required")
	}
	return issue(req, &a)
}

// Bundle is a private CA and the certificate a test server should present.
type Bundle struct {
	// Server is the handshake certificate, leaf first.
	Server tls.Certificate
	// Leaf is the parsed server leaf.
	Leaf *x509.Certificate
	// Intermediate signed the leaf. It is nil for KindSelfSigned.
	// KindMissingIntermediate sets it and leaves it out of Server.
	Intermediate *x509.Certificate
	// RootPEM is the PEM-encoded root. Empty for KindSelfSigned.
	RootPEM []byte
	// Roots trusts the root. Empty for KindSelfSigned.
	Roots *x509.CertPool
}

// Issue builds an ECDSA P-256 chain with a fresh CA. A zero clock or an unknown kind is an error.
func Issue(req Request) (Bundle, error) {
	if req.Kind == KindSelfSigned {
		return issue(req, nil)
	}
	auth, err := NewAuthority(req.Now)
	if err != nil {
		return Bundle{}, err
	}
	return issue(req, &auth)
}

func issue(req Request, auth *Authority) (Bundle, error) {
	if req.Now.IsZero() {
		return Bundle{}, errors.New("issue certificate: clock is required")
	}
	kind := req.Kind
	if kind == "" {
		kind = KindValid
	}
	switch kind {
	case KindValid, KindExpiring, KindExpired, KindNotYetValid, KindSelfSigned, KindWrongHost, KindMissingIntermediate:
	default:
		return Bundle{}, fmt.Errorf("issue certificate: unknown kind %q", kind)
	}
	host := req.Host
	if kind == KindWrongHost {
		host = WrongHost
	}
	if req.IP == nil && host == "" {
		return Bundle{}, errors.New("issue certificate: host is required")
	}
	if kind != KindSelfSigned && (auth == nil || auth.inter == nil) {
		return Bundle{}, errors.New("issue certificate: authority is required")
	}

	leafKey, err := newKey()
	if err != nil {
		return Bundle{}, err
	}
	leafTmpl := leafTemplate(req, kind, host)
	var parentCert *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	if kind == KindSelfSigned {
		parentKey = leafKey
	} else {
		parentCert = auth.inter
		parentKey = auth.interKey
	}
	leaf, err := mint(leafTmpl, parentCert, leafKey, parentKey)
	if err != nil {
		return Bundle{}, err
	}

	raw := [][]byte{leaf.Raw}
	var intermediate *x509.Certificate
	var rootPEM []byte
	roots := x509.NewCertPool()
	if kind != KindSelfSigned {
		intermediate = auth.inter
		if kind != KindMissingIntermediate {
			raw = append(raw, intermediate.Raw)
		}
		roots.AddCert(auth.root)
		rootPEM = append([]byte(nil), auth.rootPEM...)
	}
	return Bundle{
		Server: tls.Certificate{
			Certificate: raw,
			PrivateKey:  leafKey,
			Leaf:        leaf,
		},
		Leaf:         leaf,
		Intermediate: intermediate,
		RootPEM:      rootPEM,
		Roots:        roots,
	}, nil
}

type minted struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func caPair(now time.Time) ([]minted, error) {
	names := []string{"Test Root", "Test Intermediate"}
	out := make([]minted, 0, 2)
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	for _, name := range names {
		key, err := newKey()
		if err != nil {
			return nil, err
		}
		tmpl, err := caTemplate(name, now)
		if err != nil {
			return nil, err
		}
		signer := key
		parentCert := tmpl
		if parent != nil {
			signer = parentKey
			parentCert = parent
		}
		cert, err := mint(tmpl, parentCert, key, signer)
		if err != nil {
			return nil, err
		}
		out = append(out, minted{cert: cert, key: key})
		parent = cert
		parentKey = key
	}
	return out, nil
}

func caTemplate(name string, now time.Time) (*x509.Certificate, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil
}

func leafTemplate(req Request, kind, host string) *x509.Certificate {
	notBefore := req.Now.Add(-24 * time.Hour)
	notAfter := req.Now.Add(61 * 24 * time.Hour)
	switch kind {
	case KindExpiring:
		notAfter = req.Now.Add(10 * 24 * time.Hour)
	case KindExpired:
		notBefore = req.Now.Add(-48 * time.Hour)
		notAfter = req.Now.Add(-time.Hour)
	case KindNotYetValid:
		notBefore = req.Now.Add(24 * time.Hour)
		notAfter = req.Now.Add(72 * time.Hour)
	}
	cn := host
	if req.SubjectCN != "" {
		cn = req.SubjectCN
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	switch {
	case req.IP != nil:
		ip := req.IP
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		tmpl.IPAddresses = []net.IP{ip}
		tmpl.Subject.CommonName = ip.String()
	case kind == KindWrongHost:
		tmpl.DNSNames = []string{WrongHost, WrongHostAlias}
	case host != "":
		tmpl.DNSNames = []string{host}
	}
	if kind == KindMissingIntermediate {
		tmpl.IssuingCertificateURL = []string{AIAURL}
	}
	return tmpl
}

func mint(tmpl, parent *x509.Certificate, key *ecdsa.PrivateKey, signer *ecdsa.PrivateKey) (*x509.Certificate, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber = sn
	parentCert := parent
	if parentCert == nil {
		parentCert = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("issue certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("issue certificate: %w", err)
	}
	return cert, nil
}

func newKey() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("issue certificate: %w", err)
	}
	return key, nil
}

func serial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	sn, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("issue certificate: %w", err)
	}
	if sn.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return sn, nil
}
