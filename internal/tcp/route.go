package tcp

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
)

const (
	// CodeNoLocalIPv6 is the TCP code when the target has no IPv4 address and
	// this host has no route to global IPv6. The server was not dialed.
	CodeNoLocalIPv6 = "tcp.no_local_ipv6"

	// ipv6ProbeHost is a documentation-prefix global unicast address.
	// A UDP connect asks the kernel which route it would use and sends nothing.
	ipv6ProbeHost = "2001:db8::1"
	ipv6ProbePort = "53"
)

// RouteProbe reports whether this host has a route to global IPv6.
// It must return when ctx ends. The default sends no packets.
type RouteProbe func(context.Context) bool

// ProbeIPv6Route is the default probe. A UDP connect to a global IPv6
// address sends no payload. An error means this host has no such route.
func ProbeIPv6Route(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp6", net.JoinHostPort(ipv6ProbeHost, ipv6ProbePort))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// SetRoute installs the probe consulted before a global IPv6 address is dialed.
// A nil probe dials IPv6. The pipeline installs one probe per run.
func (c *Check) SetRoute(probe RouteProbe) {
	if c == nil {
		return
	}
	c.route = probe
}

func (c *Check) dropUnroutableV6(ctx context.Context, plans []planned) ([]planned, []string) {
	if !needsGlobalRoute(plans) {
		return plans, nil
	}
	if c.route == nil || c.route(ctx) {
		return plans, nil
	}
	keep := make([]planned, 0, len(plans))
	for _, p := range plans {
		if p.spec.family == FamilyV6 && !p.ready && globalDest(p.spec.address) {
			continue
		}
		keep = append(keep, p)
	}
	return keep, c.skippedV6(plans)
}

func needsGlobalRoute(plans []planned) bool {
	for _, p := range plans {
		if p.spec.family == FamilyV6 && !p.ready && globalDest(p.spec.address) {
			return true
		}
	}
	return false
}

func (c *Check) skippedV6(plans []planned) []string {
	if det, ok := c.dns.Details.(dns.Details); ok {
		if ips := addrIPs(det.Addresses.V6); len(ips) > 0 {
			return ips
		}
	}
	var out []string
	for _, p := range plans {
		if p.spec.family != FamilyV6 {
			continue
		}
		if ip := hostOf(p.spec.address); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

func addrIPs(addrs []dns.Address) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		if addr.IP != "" {
			out = append(out, addr.IP)
		}
	}
	return out
}

func globalDest(address string) bool {
	ip := net.ParseIP(hostOf(address))
	if ip == nil || ip.To4() != nil {
		return false
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func hostOf(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if i := strings.LastIndex(host, "%"); i >= 0 {
		host = host[:i]
	}
	return host
}

func noLocalIPv6(port string, ips []string) check.Result {
	summary := notTriedClause(ips)
	return check.Result{
		Name:    "tcp",
		Code:    CodeNoLocalIPv6,
		Summary: summary,
		Status:  check.StatusFail,
		Err:     errors.New(summary),
		Details: Details{
			Port:     port,
			Attempts: []Attempt{},
			NotTried: append([]string(nil), ips...),
		},
	}
}

func notTriedClause(ips []string) string {
	return "IPv6 not tried (" + strings.Join(ips, ", ") + ") because this host has no IPv6 route"
}
