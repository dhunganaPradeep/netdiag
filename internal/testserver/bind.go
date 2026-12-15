package testserver

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// errBlackholeUnsupported is why the full-backlog scenario does not run off Linux.
var errBlackholeUnsupported = errors.New("full-backlog blackhole runs on Linux only")

// ErrNonLocal is returned when a bind address is not a loopback IP and
// AllowNonlocal was not set.
type ErrNonLocal struct {
	// Addr is the address that was refused.
	Addr string
}

func (e *ErrNonLocal) Error() string {
	return fmt.Sprintf("bind %s: non-loopback address requires --allow-nonlocal", e.Addr)
}

func validateBind(host string, allow bool) error {
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("bind %s: not an IP address", host)
	}
	if ip.IsLoopback() || allow {
		return nil
	}
	return &ErrNonLocal{Addr: host}
}

// parseAdvertise checks an address DNS will hand out.
// v6 selects the family. An empty raw address means "not set".
// An unspecified address is rejected: a client cannot dial it.
func parseAdvertise(raw string, v6 bool) (net.IP, error) {
	if raw == "" {
		return nil, nil
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return nil, fmt.Errorf("advertise %s: not an IP address", raw)
	}
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("advertise %s: unspecified address is not reachable", raw)
	}
	if v6 {
		if ip.To4() != nil {
			return nil, fmt.Errorf("advertise %s: not an IPv6 address", raw)
		}
		return ip, nil
	}
	v4 := ip.To4()
	if v4 == nil {
		return nil, fmt.Errorf("advertise %s: not an IPv4 address", raw)
	}
	return v4, nil
}

func loopbackV6() bool {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "[::1]:0")
	if err != nil {
		return false
	}
	return ln.Close() == nil
}
