package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"testing"
	"time"
)

func TestIssue(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	host := "example.com"
	tests := []struct {
		kind      string
		presented int
		verify    bool
		aia       bool
	}{
		{kind: KindValid, presented: 2, verify: true},
		{kind: KindExpiring, presented: 2, verify: true},
		{kind: KindExpired, presented: 2},
		{kind: KindNotYetValid, presented: 2},
		{kind: KindSelfSigned, presented: 1},
		{kind: KindWrongHost, presented: 2},
		{kind: KindMissingIntermediate, presented: 1, aia: true},
	}
	for _, tt := range tests {
		t.Run(tt.kind, func(t *testing.T) {
			t.Parallel()
			b, err := Issue(Request{Kind: tt.kind, Host: host, Now: now})
			if err != nil {
				t.Fatalf("issue: %v", err)
			}
			key, ok := b.Server.PrivateKey.(*ecdsa.PrivateKey)
			if !ok || key.Curve != elliptic.P256() {
				t.Fatalf("key %T", b.Server.PrivateKey)
			}
			if len(b.Server.Certificate) != tt.presented {
				t.Fatalf("chain %d, want %d", len(b.Server.Certificate), tt.presented)
			}
			if b.Leaf == nil {
				t.Fatal("nil leaf")
			}
			if tt.aia && (len(b.Leaf.IssuingCertificateURL) != 1 || b.Leaf.IssuingCertificateURL[0] != AIAURL) {
				t.Fatalf("aia %v", b.Leaf.IssuingCertificateURL)
			}
			if !tt.aia && len(b.Leaf.IssuingCertificateURL) != 0 {
				t.Fatalf("unexpected aia %v", b.Leaf.IssuingCertificateURL)
			}
			if tt.kind == KindExpiring && !b.Leaf.NotAfter.Equal(now.Add(10*24*time.Hour)) {
				t.Fatalf("notAfter %s", b.Leaf.NotAfter)
			}
			if tt.kind == KindValid && !b.Leaf.NotAfter.Equal(now.Add(61*24*time.Hour)) {
				t.Fatalf("notAfter %s", b.Leaf.NotAfter)
			}
			if tt.kind == KindSelfSigned {
				if b.Intermediate != nil || len(b.RootPEM) != 0 {
					t.Fatal("self-signed has a CA")
				}
				return
			}
			if b.Intermediate == nil || len(b.RootPEM) == 0 {
				t.Fatal("missing CA")
			}
			opts := x509.VerifyOptions{
				DNSName:     host,
				Roots:       b.Roots,
				CurrentTime: now,
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			if tt.kind != KindMissingIntermediate {
				opts.Intermediates = poolOf(b.Intermediate)
			}
			_, err = b.Leaf.Verify(opts)
			if tt.verify && err != nil {
				t.Fatalf("verify: %v", err)
			}
			if !tt.verify && err == nil {
				t.Fatal("verify succeeded")
			}
			if tt.kind == KindWrongHost {
				opts.DNSName = WrongHost
				if _, err = b.Leaf.Verify(opts); err != nil {
					t.Fatalf("verify wrong host name: %v", err)
				}
			}
			if tt.kind == KindMissingIntermediate {
				opts.Intermediates = poolOf(b.Intermediate)
				if _, err = b.Leaf.Verify(opts); err != nil {
					t.Fatalf("verify with intermediate: %v", err)
				}
			}
		})
	}
}

func TestIssueRequiresClock(t *testing.T) {
	t.Parallel()
	if _, err := Issue(Request{Host: "example.com"}); err == nil {
		t.Fatal("expected error")
	}
}

func poolOf(cert *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(cert)
	return p
}
