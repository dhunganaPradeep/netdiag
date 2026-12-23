package tlsdiag

import (
	"context"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/testserver/certs"
)

// addrDialer hands out one side of a pipe per address.
type addrDialer struct {
	mu    sync.Mutex
	conns map[string]net.Conn
}

func (d *addrDialer) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns[address], nil
}

func runPeers(ctx context.Context, t *testing.T, opts Options, peers ...func(net.Conn)) (check.Result, *Check) {
	t.Helper()
	d := &addrDialer{conns: map[string]net.Conn{}}
	var addrs []dns.Address
	for i, fn := range peers {
		ip := net.IPv4(192, 0, 2, byte(i+1)).String()
		client, server := net.Pipe()
		done := startPeer(t, server, fn)
		t.Cleanup(func() {
			_ = server.Close()
			<-done
		})
		d.conns[ip+":443"] = client
		addrs = append(addrs, dns.Address{IP: ip})
	}
	tgt := mustParse(t, "https://example.com/")
	tcpC := tcp.New(tgt, check.Result{
		Name: "dns", Status: check.StatusPass, Details: dns.Details{Addresses: dns.Addresses{V4: addrs}},
	}, d)
	tcpC.KeepLosers()
	tcpRes := tcpC.Run(context.Background())
	if tcpRes.Status != check.StatusPass {
		t.Fatalf("tcp %s %q", tcpRes.Status, tcpRes.Summary)
	}
	c := New(tgt, tcpRes, tcpC, opts)
	t.Cleanup(func() { _ = c.Close() })
	return c.Run(ctx), c
}

func TestAddressesDisagree(t *testing.T) {
	t.Parallel()
	auth, err := certs.NewAuthority(fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(kind string) func(net.Conn) {
		b, err := auth.Issue(certs.Request{Kind: kind, Host: "example.com", Now: fixedNow})
		if err != nil {
			t.Fatal(err)
		}
		return tlsPeer(b.Server, nil, nil)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(auth.RootPEM()) {
		t.Fatal("root pem")
	}
	valid, expired, expiring, wrong := issue(certs.KindValid), issue(certs.KindExpired), issue(certs.KindExpiring), issue(certs.KindWrongHost)
	tests := []struct {
		name     string
		peers    []func(net.Conn)
		insecure bool
		status   check.Status
		code     string
		summary  string
		address  string
	}{
		{
			name: "all valid", peers: []func(net.Conn){valid, valid},
			status: check.StatusPass, code: "tls.valid", summary: "certificate valid, expires in 61d",
		},
		{
			name: "one expired", peers: []func(net.Conn){valid, expired, valid},
			status: check.StatusWarn, code: CodePartial,
			summary: "1 of 3 addresses did worse: 192.0.2.2 certificate expired; check the local clock",
		},
		{
			name: "first is expired and http moves to the good address", peers: []func(net.Conn){expired, valid},
			status: check.StatusWarn, code: CodePartial, address: "192.0.2.2:443",
			summary: "1 of 2 addresses did worse: 192.0.2.1 certificate expired; check the local clock",
		},
		{
			name: "one expires soon", peers: []func(net.Conn){valid, expiring},
			status: check.StatusWarn, code: CodePartial, address: "192.0.2.1:443",
			summary: "1 of 2 addresses did worse: 192.0.2.2 certificate expires in 10d",
		},
		{
			name: "insecure still names the address", peers: []func(net.Conn){valid, expired}, insecure: true,
			status: check.StatusWarn, code: CodePartial, address: "192.0.2.1:443",
			summary: "1 of 2 addresses did worse: 192.0.2.2 would fail without --insecure: certificate expired; check the local clock",
		},
		{
			name: "every address fails and the first is reported", peers: []func(net.Conn){expired, wrong},
			status: check.StatusFail, code: "tls.expired", address: "192.0.2.1:443",
			summary: "certificate expired; check the local clock",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, c := runPeers(ctx, t, Options{Roots: pool, Now: frozen, Insecure: tt.insecure}, tt.peers...)
			if got.Status != tt.status || got.Code != tt.code || got.Summary != tt.summary {
				t.Fatalf("got  %s %s %q\nwant %s %s %q", got.Status, got.Code, got.Summary, tt.status, tt.code, tt.summary)
			}
			det := detOf(t, got)
			if len(det.Addresses) != len(tt.peers) {
				t.Fatalf("addresses %+v", det.Addresses)
			}
			if tt.address != "" && det.Address != tt.address {
				t.Fatalf("address %s, want %s", det.Address, tt.address)
			}
			if tt.status != check.StatusFail && c.Conn() == nil {
				t.Fatal("no connection for http")
			}
		})
	}
}

func TestStalledAddressIsBounded(t *testing.T) {
	t.Parallel()
	b := mustIssue(t, certs.KindValid)
	stall := func(conn net.Conn) {
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	got, _ := runPeers(ctx, t, Options{Roots: b.Roots, Now: frozen}, tlsPeer(b.Server, nil, nil), stall)
	if took := time.Since(start); took > 15*time.Second {
		t.Fatalf("waited %s for the stalled address", took)
	}
	det := detOf(t, got)
	if got.Code != CodePartial || det.Addresses[1].Class != ClassTimeout || !strings.Contains(det.Addresses[1].Error, "not waited full timeout") {
		t.Fatalf("%s %+v", got.Code, det.Addresses)
	}
}

func TestInterruptIsNotABadAddress(t *testing.T) {
	t.Parallel()
	good := peer{address: "192.0.2.1:443", res: check.Result{Status: check.StatusPass, Details: Details{Class: ClassValid}}}
	stopped := peer{address: "192.0.2.2:443", res: check.Result{Status: check.StatusFail, Err: context.Canceled}}
	peers, winner := finished([]peer{stopped, good}, 1)
	if len(peers) != 1 || winner != 0 || peers[0].address != good.address {
		t.Fatalf("%+v winner %d", peers, winner)
	}
	peers, winner = finished([]peer{stopped, stopped}, 1)
	if len(peers) != 1 || winner != 0 {
		t.Fatalf("%+v winner %d", peers, winner)
	}
}
