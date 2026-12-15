// Package tlsdiag checks the TLS handshake on the connection TCP already opened.
// Verification is turned off for the handshake and then performed with x509.Verify,
// so a bad certificate still produces a chain, a protocol, and an expiry.
package tlsdiag
