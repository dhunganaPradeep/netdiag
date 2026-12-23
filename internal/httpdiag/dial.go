package httpdiag

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
	"golang.org/x/net/idna"
)

// dialer returns the handed-over connection once, then dials under our policy.
type dialer struct {
	addr     string
	wantTLS  bool
	conn     net.Conn
	resolver dns.Resolver
	family   string
	tlsOpts  tlsdiag.Options
	rec      *recorder

	mu    sync.Mutex
	taken bool

	took  atomic.Int32
	fresh atomic.Int32
}

func (d *dialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	if c := d.take(addr, false); c != nil {
		return c, nil
	}
	return d.dialFresh(ctx, addr, false)
}

func (d *dialer) DialTLSContext(ctx context.Context, _, addr string) (net.Conn, error) {
	if c := d.take(addr, true); c != nil {
		return c, nil
	}
	return d.dialFresh(ctx, addr, true)
}

func (d *dialer) take(addr string, wantTLS bool) net.Conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.taken || d.conn == nil || d.wantTLS != wantTLS || d.addr != addr {
		return nil
	}
	d.taken = true
	c := d.conn
	d.conn = nil
	d.took.Add(1)
	if d.rec != nil {
		d.rec.markHandoff()
	}
	return c
}

// Close closes the handed-over connection if the transport never took it.
func (d *dialer) Close() error {
	d.mu.Lock()
	c := d.conn
	d.conn = nil
	d.taken = true
	d.mu.Unlock()
	if c == nil {
		return nil
	}
	if err := c.Close(); err != nil {
		return fmt.Errorf("close http connection: %w", err)
	}
	return nil
}

func (d *dialer) dialFresh(ctx context.Context, addr string, wantTLS bool) (net.Conn, error) {
	d.fresh.Add(1)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	var raw net.Conn
	if ip := net.ParseIP(host); ip != nil {
		raw, err = d.dialLiteral(ctx, host, port, ip)
	} else {
		raw, err = d.dialName(ctx, host, port)
	}
	if err != nil || !wantTLS {
		return raw, err
	}
	sni, dnsName := tlsNames(host)
	start := time.Now()
	conn, note, err := tlsdiag.HandshakeConn(ctx, raw, sni, dnsName, d.tlsOpts)
	if d.rec != nil {
		d.rec.setTLS(time.Since(start))
		if note != "" {
			d.rec.setNote(note)
		}
	}
	if err != nil {
		return nil, &markedError{code: "http.tls", err: err}
	}
	return conn, nil
}

func (d *dialer) dialLiteral(ctx context.Context, host, port string, ip net.IP) (net.Conn, error) {
	network := "tcp6"
	if ip.To4() != nil {
		network = "tcp4"
	}
	if (d.family == tcp.FamilyV4 && network != "tcp4") || (d.family == tcp.FamilyV6 && network != "tcp6") {
		return nil, wrongFamily(d.family)
	}
	start := time.Now()
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, network, net.JoinHostPort(host, port))
	if d.rec != nil {
		d.rec.setConnect(time.Since(start))
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (d *dialer) dialName(ctx context.Context, host, port string) (net.Conn, error) {
	if d.resolver == nil {
		return nil, errors.New("no resolver configured")
	}
	start := time.Now()
	v4, v6, err := lookupBoth(ctx, d.resolver, host)
	if d.rec != nil {
		d.rec.setDNS(time.Since(start))
	}
	if err != nil {
		return nil, &markedError{code: "http.dns", err: err}
	}
	switch d.family {
	case tcp.FamilyV4:
		v6 = ""
	case tcp.FamilyV6:
		v4 = ""
	}
	if v4 == "" && v6 == "" {
		return nil, &markedError{code: "http.dns", err: wrongFamily(d.family)}
	}
	start = time.Now()
	conn, err := raceDial(ctx, port, v4, v6)
	if d.rec != nil {
		d.rec.setConnect(time.Since(start))
	}
	return conn, err
}

func wrongFamily(family string) error {
	if family == tcp.FamilyV6 {
		return errors.New("redirect target has no IPv6 address, and --ipv6 was set")
	}
	return errors.New("redirect target has no IPv4 address, and --ipv4 was set")
}

func tlsNames(host string) (string, string) {
	ip := net.ParseIP(host)
	if ip == nil {
		return host, host
	}
	if v4 := ip.To4(); v4 != nil {
		return "", v4.String()
	}
	return "", ip.String()
}

func lookupBoth(ctx context.Context, r dns.Resolver, host string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	var a, aaaa dns.Answer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		a = r.Lookup(ctx, host, dns.TypeA)
	}()
	go func() {
		defer wg.Done()
		aaaa = r.Lookup(ctx, host, dns.TypeAAAA)
	}()
	wg.Wait()
	v4 := firstIP(a, true)
	v6 := firstIP(aaaa, false)
	if v4 == "" && v6 == "" {
		return "", "", dnsFailure(a, aaaa)
	}
	return v4, v6, nil
}

func firstIP(ans dns.Answer, want4 bool) string {
	for _, addr := range ans.Addrs {
		ip := net.ParseIP(addr.IP)
		if ip == nil {
			continue
		}
		if want4 {
			if v4 := ip.To4(); v4 != nil {
				return v4.String()
			}
			continue
		}
		if ip.To4() == nil {
			return ip.String()
		}
	}
	return ""
}

func dnsFailure(a, aaaa dns.Answer) error {
	switch {
	case a.Class == dns.ClassNXDOMAIN || aaaa.Class == dns.ClassNXDOMAIN:
		return errors.New("NXDOMAIN: name does not exist")
	case a.Class == dns.ClassTimeout || aaaa.Class == dns.ClassTimeout:
		if a.Err != nil {
			return a.Err
		}
		if aaaa.Err != nil {
			return aaaa.Err
		}
		return context.DeadlineExceeded
	case a.Class == dns.ClassNodata && (aaaa.Class == dns.ClassNodata || aaaa.Class == ""):
		return errors.New("NODATA: name has no address records")
	case a.Err != nil:
		return a.Err
	case aaaa.Err != nil:
		return aaaa.Err
	default:
		return errors.New("DNS lookup failed")
	}
}

type candidate struct {
	network string
	addr    string
	v6      bool
}

func raceDial(ctx context.Context, port, v4, v6 string) (net.Conn, error) {
	var cands []candidate
	if v6 != "" {
		cands = append(cands, candidate{network: "tcp6", addr: net.JoinHostPort(v6, port), v6: true})
	}
	if v4 != "" {
		cands = append(cands, candidate{network: "tcp4", addr: net.JoinHostPort(v4, port)})
	}
	if len(cands) == 0 {
		return nil, errors.New("DNS lookup failed")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
		v6   bool
	}
	ch := make(chan result, len(cands))
	var nd net.Dialer
	for _, c := range cands {
		go func() {
			conn, err := nd.DialContext(ctx, c.network, c.addr)
			ch <- result{conn: conn, err: err, v6: c.v6}
		}()
	}
	var ok []result
	var errs []error
	for n := 0; n < len(cands); n++ {
		r := <-ch
		if r.err != nil || r.conn == nil {
			if r.err != nil {
				errs = append(errs, r.err)
			}
			continue
		}
		ok = append(ok, r)
		cancel()
	}
	if len(ok) == 0 {
		return nil, pickDialErr(errs)
	}
	winner := ok[0]
	for _, r := range ok[1:] {
		if r.v6 && !winner.v6 {
			_ = winner.conn.Close()
			winner = r
			continue
		}
		_ = r.conn.Close()
	}
	return winner.conn, nil
}

func pickDialErr(errs []error) error {
	var fallback error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			if fallback == nil {
				fallback = err
			}
			continue
		}
		return err
	}
	if fallback != nil {
		return fallback
	}
	return errors.New("dial failed")
}

// requestAddr is the host:port net/http passes to DialTLSContext.
// ASCII hosts keep their case, matching idnaASCII in the standard library.
func requestAddr(host, port, scheme string) string {
	if host != "" && !isASCII(host) {
		if ascii, err := idna.Lookup.ToASCII(host); err == nil && ascii != "" {
			host = ascii
		}
	}
	if port == "" {
		if strings.EqualFold(scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}
