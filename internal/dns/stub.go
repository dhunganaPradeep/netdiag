package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const maxCNAMEHops = 8

// Exchanger sends one DNS message and returns the response bytes.
// network is "udp" or "tcp". TCP framing is the exchanger's job.
type Exchanger interface {
	// Exchange writes query to addr and returns the DNS message without a TCP length prefix.
	Exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error)
}

type stubResolver struct {
	servers []string
	ex      Exchanger
}

func newStub(servers []string, ex Exchanger) (*stubResolver, error) {
	if len(servers) == 0 {
		return nil, errors.New("dns: no nameservers")
	}
	if ex == nil {
		ex = netExchanger{}
	}
	cp := make([]string, len(servers))
	copy(cp, servers)
	return &stubResolver{servers: cp, ex: ex}, nil
}

// Lookup queries one record type, following CNAMEs.
// One dropped UDP query is resent per nameserver. A truncated UDP answer is retried over TCP.
func (s *stubResolver) Lookup(ctx context.Context, name string, qtype RRType) Answer {
	start := time.Now()
	ans := s.follow(ctx, normName(name), dnsmessage.Type(qtype))
	ans.Duration = time.Since(start)
	return ans
}

func (s *stubResolver) follow(ctx context.Context, name string, qtype dnsmessage.Type) Answer {
	seen := map[string]bool{name: true}
	current := name
	var chain []string
	var server string
	for hop := 0; ; hop++ {
		if err := ctx.Err(); err != nil {
			return Answer{Chain: chain, Class: ClassTimeout, Resolver: server, Err: err}
		}
		msg, srv, class, err := s.exchangeName(ctx, current, qtype)
		if srv != "" {
			server = srv
		}
		if class != "" {
			return Answer{Chain: chain, Class: class, Resolver: server, Err: err}
		}
		rcode := rcodeString(msg.RCode)
		hopsLeft := maxCNAMEHops - len(chain)
		walked, terminal, loop, limited := walkCNAME(current, cnameTargets(msg), seen, hopsLeft)
		chain = append(chain, walked...)
		if loop {
			return Answer{Chain: chain, Class: ClassCNAMELoop, RCode: rcode, Resolver: server}
		}
		if limited {
			return Answer{Chain: chain, Class: ClassCNAMELimit, RCode: rcode, Resolver: server}
		}
		if msg.RCode != dnsmessage.RCodeSuccess && msg.RCode != dnsmessage.RCodeNameError {
			return Answer{Chain: chain, Class: ClassServfail, RCode: rcode, Resolver: server}
		}
		if msg.RCode == dnsmessage.RCodeNameError {
			return Answer{Chain: chain, Class: ClassNXDOMAIN, RCode: "NXDOMAIN", Resolver: server}
		}
		addrs := addressesFor(msg, qtype, terminal)
		if len(addrs) > 0 {
			return Answer{Addrs: addrs, Chain: chain, Class: ClassOK, RCode: "NOERROR", Resolver: server}
		}
		if terminal == current || hop >= maxCNAMEHops {
			if terminal != current {
				return Answer{Chain: chain, Class: ClassCNAMELimit, RCode: rcode, Resolver: server}
			}
			return Answer{Chain: chain, Class: ClassNodata, RCode: "NOERROR", Resolver: server}
		}
		current = terminal
	}
}

func (s *stubResolver) exchangeName(ctx context.Context, name string, qtype dnsmessage.Type) (*dnsmessage.Message, string, string, error) {
	var lastClass string
	var lastErr error
	var lastServer string
	for i, server := range s.servers {
		if err := ctx.Err(); err != nil {
			return nil, lastServer, ClassTimeout, err
		}
		attemptCtx, cancel := attemptContext(ctx, len(s.servers)-i)
		msg, class, err := s.exchangeServer(attemptCtx, server, name, qtype)
		if cancel != nil {
			cancel()
		}
		lastServer = server
		if class == "" {
			return msg, server, "", nil
		}
		lastClass, lastErr = class, err
		if class != ClassTimeout && class != ClassNetwork {
			return nil, server, class, err
		}
	}
	if lastClass == "" {
		lastClass = ClassNetwork
		lastErr = errors.New("dns: no nameservers")
	}
	return nil, lastServer, lastClass, lastErr
}

func attemptContext(ctx context.Context, serversLeft int) (context.Context, context.CancelFunc) {
	dl, ok := ctx.Deadline()
	if !ok {
		return ctx, nil
	}
	budget := attemptBudget(time.Until(dl), serversLeft)
	return context.WithTimeout(ctx, budget)
}

func attemptBudget(remaining time.Duration, left int) time.Duration {
	if left <= 1 {
		if remaining < 0 {
			return 0
		}
		return remaining
	}
	if remaining <= 0 {
		return 0
	}
	return remaining / time.Duration(left)
}

func (s *stubResolver) exchangeServer(ctx context.Context, server, name string, qtype dnsmessage.Type) (*dnsmessage.Message, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, ClassTimeout, err
	}
	id, err := newQueryID()
	if err != nil {
		return nil, ClassNetwork, err
	}
	query, err := buildQuery(id, name, qtype)
	if err != nil {
		return nil, ClassNetwork, err
	}
	raw, err := s.exchangeUDP(ctx, server, query)
	if err != nil {
		return nil, classifyTransport(err), err
	}
	hdr, err := responseHeader(raw)
	if err != nil {
		return nil, ClassNetwork, err
	}
	if hdr.ID != id || !hdr.Response {
		return nil, ClassNetwork, errors.New("dns response: id or flags do not match the query")
	}
	if hdr.Truncated {
		raw, err = s.ex.Exchange(ctx, "tcp", server, query)
		if err != nil {
			return nil, classifyTransport(err), err
		}
	}
	msg, err := parseResponse(raw, id, name, qtype)
	if err != nil {
		return nil, ClassNetwork, err
	}
	return &msg, "", nil
}

// exchangeUDP sends the query once and, if that exchange times out while ctx
// is still active, sends it once more. The first send gets half of the time
// left on ctx so a lost packet cannot consume the whole server share.
func (s *stubResolver) exchangeUDP(ctx context.Context, server string, query []byte) ([]byte, error) {
	first, cancel := udpFirstContext(ctx)
	if cancel != nil {
		defer cancel()
	}
	raw, err := s.ex.Exchange(first, "udp", server, query)
	if err == nil {
		return raw, nil
	}
	if ctx.Err() != nil || !udpRetryable(err) {
		return nil, err
	}
	return s.ex.Exchange(ctx, "udp", server, query)
}

func udpFirstContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return ctx, nil
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return ctx, nil
	}
	return context.WithTimeout(ctx, remaining/2)
}

func udpRetryable(err error) bool {
	return classifyTransport(err) == ClassTimeout
}

func classifyTransport(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ClassTimeout
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return ClassTimeout
	}
	return ClassNetwork
}

func cnameTargets(msg *dnsmessage.Message) map[string]string {
	out := make(map[string]string)
	for _, ans := range msg.Answers {
		body, ok := ans.Body.(*dnsmessage.CNAMEResource)
		if !ok {
			continue
		}
		out[normName(ans.Header.Name.String())] = normName(body.CNAME.String())
	}
	return out
}

func walkCNAME(start string, cnames map[string]string, seen map[string]bool, hopsLeft int) (chain []string, terminal string, loop, limited bool) {
	terminal = start
	for {
		next, ok := cnames[terminal]
		if !ok || next == "" {
			return chain, terminal, false, false
		}
		if seen[next] {
			return chain, terminal, true, false
		}
		if hopsLeft <= 0 {
			return chain, terminal, false, true
		}
		seen[next] = true
		chain = append(chain, next)
		terminal = next
		hopsLeft--
	}
}

func addressesFor(msg *dnsmessage.Message, qtype dnsmessage.Type, owner string) []Address {
	var out []Address
	seen := make(map[string]bool)
	for _, ans := range msg.Answers {
		if normName(ans.Header.Name.String()) != owner {
			continue
		}
		ip, ok := recordIP(ans, qtype)
		if !ok || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, withTTL(ip, ans.Header.TTL))
	}
	return out
}

func recordIP(ans dnsmessage.Resource, qtype dnsmessage.Type) (string, bool) {
	switch qtype {
	case dnsmessage.TypeA:
		body, ok := ans.Body.(*dnsmessage.AResource)
		if !ok {
			return "", false
		}
		ip := net.IP(body.A[:]).To4()
		if ip == nil {
			return "", false
		}
		return ip.String(), true
	case dnsmessage.TypeAAAA:
		body, ok := ans.Body.(*dnsmessage.AAAAResource)
		if !ok {
			return "", false
		}
		ip := net.IP(body.AAAA[:])
		if ip.To4() != nil {
			return "", false
		}
		return ip.String(), true
	default:
		return "", false
	}
}

func withTTL(ip string, ttl uint32) Address {
	v := ttl
	return Address{IP: ip, TTL: &v}
}

type netExchanger struct{}

func (netExchanger) Exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s %s: %w", network, addr, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set dns deadline: %w", err)
		}
	}
	if network == "tcp" {
		return exchangeTCP(conn, query)
	}
	return exchangeUDP(conn, query)
}

func exchangeTCP(conn net.Conn, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("dns query too large")
	}
	buf := make([]byte, 2+len(query))
	// Length is bounded above, so the conversion cannot overflow.
	binary.BigEndian.PutUint16(buf[:2], uint16(len(query))) //nolint:gosec // G115 checked len(query) <= 65535
	copy(buf[2:], query)
	if _, err := conn.Write(buf); err != nil {
		return nil, fmt.Errorf("write dns tcp: %w", err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, fmt.Errorf("read dns tcp length: %w", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return nil, errors.New("empty dns tcp response")
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(conn, out); err != nil {
		return nil, fmt.Errorf("read dns tcp: %w", err)
	}
	return out, nil
}

// A UDP DNS datagram can be 65535 bytes. Allocating that on every query was
// about a third of the bytes in a loopback check, so the buffer is reused.
var udpBuffers sync.Pool

func getUDPBuffer() []byte {
	if v := udpBuffers.Get(); v != nil {
		return *v.(*[]byte)
	}
	return make([]byte, 65535)
}

func putUDPBuffer(buf []byte) {
	full := buf[:cap(buf)]
	udpBuffers.Put(&full)
}

func exchangeUDP(conn net.Conn, query []byte) ([]byte, error) {
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("write dns udp: %w", err)
	}
	buf := getUDPBuffer()
	defer putUDPBuffer(buf)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read dns udp: %w", err)
	}
	if n == 0 {
		return nil, errors.New("empty dns udp response")
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}
