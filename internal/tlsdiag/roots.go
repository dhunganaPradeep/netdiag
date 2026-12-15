package tlsdiag

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
)

// LoadCAs reads a PEM file of CA certificates. The file replaces the system
// trust store. A missing file or a file with no certificate is an error.
// The error text does not include the file body. Private-key blocks are ignored.
func LoadCAs(path string) (*x509.CertPool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("cacert: missing file")
	}
	// The path is the --cacert flag. The CLI rejects a bad file before a check runs.
	data, err := os.ReadFile(path) //nolint:gosec // G304: path is the --cacert flag, not a remote string
	if err != nil {
		return nil, fmt.Errorf("cacert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("cacert: no certificates")
	}
	return pool, nil
}

func loadPool(roots *x509.CertPool, trustFn func() (*x509.CertPool, error)) (*x509.CertPool, error) {
	if roots != nil {
		return roots, nil
	}
	if trustFn != nil {
		return trustFn()
	}
	return x509.SystemCertPool()
}

func poolEmpty(pool *x509.CertPool) bool {
	if pool == nil {
		return true
	}
	return pool.Equal(x509.NewCertPool())
}
