package testserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestBlackholeOnly(t *testing.T) {
	addr, stop, err := listenBlackhole()
	if errors.Is(err, errBlackholeUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("dial %s completed; accept queue was not full", addr)
	}
}

func TestStartAnswersNXDOMAIN(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Start(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if srv.DNSAddr() == "" || srv.CAPath() == "" {
		t.Fatalf("dns %q ca %q", srv.DNSAddr(), srv.CAPath())
	}
	raw := query(t, "nxdomain.test", dnsmessage.TypeA)
	got := exchange(t, srv.DNSAddr(), raw)
	var msg dnsmessage.Message
	if err := msg.Unpack(got); err != nil {
		t.Fatal(err)
	}
	if msg.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("rcode %d", msg.RCode)
	}
	var n int
	for _, sc := range srv.Scenarios() {
		if sc.URL == "" {
			t.Fatalf("%s has no url", sc.Name)
		}
		n++
	}
	if n < 30 {
		t.Fatalf("scenarios %d", n)
	}
	if runtime.GOOS == "linux" {
		blackhole := scenarioByName(t, srv, "tcp-blackhole")
		if blackhole.SkipReason() != "" {
			t.Fatal(blackhole.SkipReason())
		}
	}
}

func scenarioByName(t *testing.T, srv *Server, name string) Scenario {
	t.Helper()
	for _, sc := range srv.Scenarios() {
		if sc.Name == name {
			return sc
		}
	}
	t.Fatalf("scenario %s missing", name)
	return Scenario{}
}

func aAddress(t *testing.T, raw []byte) string {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if len(msg.Answers) != 1 {
		t.Fatalf("answers %d rcode %d", len(msg.Answers), msg.RCode)
	}
	a, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("%T", msg.Answers[0].Body)
	}
	return net.IP(a.A[:]).String()
}

func query(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatal(err)
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func exchange(t *testing.T, addr string, raw []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestAdvertiseIPAnswers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Start(ctx, Options{AdvertiseIP: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if !strings.HasPrefix(srv.DNSAddr(), "192.0.2.10:") {
		t.Fatalf("dns addr %s", srv.DNSAddr())
	}
	_, port, err := net.SplitHostPort(srv.DNSAddr())
	if err != nil {
		t.Fatal(err)
	}
	raw := query(t, "ok.test", dnsmessage.TypeA)
	got := aAddress(t, exchange(t, net.JoinHostPort("127.0.0.1", port), raw))
	if got != "192.0.2.10" {
		t.Fatalf("A %s", got)
	}
	var buf bytes.Buffer
	if err := srv.Manifest(&buf); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "dns\t192.0.2.10:") {
		t.Fatalf("manifest dns line: %s", text)
	}
	if !strings.Contains(text, "http-200\t") || !strings.Contains(text, "\tok\t0\t") {
		t.Fatal(text)
	}
	drop := scenarioByName(t, srv, "tcp-drop")
	if !strings.Contains(drop.SkipReason(), "iptables DROP was not applied") {
		t.Fatal(drop.SkipReason())
	}
	if strings.ContainsAny(drop.SkipReason(), "\t\n") {
		t.Fatal(drop.SkipReason())
	}
	blackhole := scenarioByName(t, srv, "tcp-blackhole")
	if runtime.GOOS == "linux" && !strings.Contains(blackhole.SkipReason(), "not loopback") {
		t.Fatal(blackhole.SkipReason())
	}
}

func TestAdvertiseDoesNotRelaxBind(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := Start(ctx, Options{Addr: "0.0.0.0", AdvertiseIP: "192.0.2.10"})
	var refused *ErrNonLocal
	if !errors.As(err, &refused) {
		t.Fatalf("got %v", err)
	}
	_, err = Start(ctx, Options{AdvertiseIP: "2001:db8::10"})
	if err == nil {
		t.Fatal("ipv6 accepted as advertise-ip")
	}
}

func TestTruncatedFallsBackToTCP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Start(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	raw := query(t, "trunc.test", dnsmessage.TypeA)
	udp := exchange(t, srv.DNSAddr(), raw)
	var msg dnsmessage.Message
	if err := msg.Unpack(udp); err != nil {
		t.Fatal(err)
	}
	if !msg.Truncated {
		t.Fatal("udp response was not truncated")
	}
	tcp := exchangeTCP(t, srv.DNSAddr(), raw)
	msg = dnsmessage.Message{}
	if err := msg.Unpack(tcp); err != nil {
		t.Fatal(err)
	}
	if msg.Truncated || len(msg.Answers) == 0 {
		t.Fatalf("tcp truncated=%v answers=%d", msg.Truncated, len(msg.Answers))
	}
}

func exchangeTCP(t *testing.T, addr string, raw []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if len(raw) > 65535 {
		t.Fatal("query too long")
	}
	buf := make([]byte, 2+len(raw))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(raw))) //nolint:gosec // G115 checked len(raw) <= 65535
	copy(buf[2:], raw)
	if _, err := conn.Write(buf); err != nil {
		t.Fatal(err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	out := make([]byte, n)
	if _, err := io.ReadFull(conn, out); err != nil {
		t.Fatal(err)
	}
	return out
}
