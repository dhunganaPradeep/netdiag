package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/target"
)

func TestIPv6RouteOverlapsDNS(t *testing.T) {
	t.Parallel()
	probeStarted := make(chan struct{})
	var calls atomic.Int32
	var dials guardDialer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	raw := "http://dual.example:" + u.Port() + "/health"
	stdout, stderr, code := runBuffers(t, []string{
		"check", "--json", "--timeout", "2s", "--overall-timeout", "5s", raw,
	}, constructors{
		dial: &dials,
		route: func(context.Context) bool {
			calls.Add(1)
			select {
			case <-probeStarted:
			default:
				close(probeStarted)
			}
			return false
		},
		newDNS: func(tgt target.Target, _ dns.SystemOptions) (*dns.Check, error) {
			return dns.New(tgt, waitResolver{
				started: probeStarted,
				v4:      []string{"127.0.0.1"},
				v6:      []string{"2001:db8::10", "2001:db8::11"},
			}), nil
		},
	})
	if code != ExitOK || stderr != "" {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
	}
	if calls.Load() != 1 {
		t.Fatalf("probe calls %d, want 1", calls.Load())
	}
	if dials.v6.Load() != 0 {
		t.Fatal("ipv6 was dialed")
	}
	doc := decodeJSONDoc(t, stdout)
	if doc.Host.IPv6Route {
		t.Fatal("host.ipv6_route")
	}
	if doc.Status != "PASS" || doc.Diagnosis.Code != "ok" {
		t.Fatalf("status %s diagnosis %s", doc.Status, doc.Diagnosis.Code)
	}
	tcpPhase := doc.Phases[1]
	if tcpPhase.Name != "tcp" || tcpPhase.Status != "PASS" || tcpPhase.Code != "tcp.ok" {
		t.Fatalf("tcp %#v", tcpPhase)
	}
	if !strings.Contains(tcpPhase.Summary, "2001:db8::10") || !strings.Contains(tcpPhase.Summary, "2001:db8::11") || !strings.Contains(tcpPhase.Summary, "no IPv6 route") {
		t.Fatalf("summary %q", tcpPhase.Summary)
	}
	found := false
	for _, obs := range doc.Diagnosis.Observations {
		if obs.Code == "obs.no_local_ipv6" {
			found = true
		}
	}
	if !found {
		t.Fatalf("observations %#v", doc.Diagnosis.Observations)
	}
}

func TestAAAAOnlyNoLocalIPv6(t *testing.T) {
	t.Parallel()
	var dials guardDialer
	stdout, stderr, code := runBuffers(t, []string{
		"check", "--json", "--timeout", "2s", "--overall-timeout", "5s", "https://v6only.example/health",
	}, constructors{
		dial:  &dials,
		route: func(context.Context) bool { return false },
		newDNS: func(tgt target.Target, _ dns.SystemOptions) (*dns.Check, error) {
			return dns.New(tgt, waitResolver{v6: []string{"2001:db8::10"}}), nil
		},
	})
	if code != ExitFailure || stderr != "" {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
	}
	if dials.v6.Load() != 0 || dials.v4.Load() != 0 {
		t.Fatalf("dialed v4 %d v6 %d", dials.v4.Load(), dials.v6.Load())
	}
	doc := decodeJSONDoc(t, stdout)
	if doc.Host.IPv6Route || doc.Diagnosis.Code != "tcp.no_local_ipv6" {
		t.Fatalf("route %v code %s\n%s", doc.Host.IPv6Route, doc.Diagnosis.Code, doc.Diagnosis.Primary)
	}
	if !strings.Contains(doc.Diagnosis.Primary, "this machine, not the server") {
		t.Fatalf("primary %q", doc.Diagnosis.Primary)
	}
	if len(doc.Diagnosis.Observations) != 0 {
		t.Fatalf("observations %#v", doc.Diagnosis.Observations)
	}
	if doc.Phases[1].Code != "tcp.no_local_ipv6" || doc.Phases[2].Status != "SKIP" || doc.Phases[3].Status != "SKIP" {
		t.Fatalf("phases %#v", doc.Phases)
	}
}

type guardDialer struct {
	v4 atomic.Int32
	v6 atomic.Int32
}

func (d *guardDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network == "tcp6" {
		d.v6.Add(1)
		return nil, errors.New("dialed")
	}
	d.v4.Add(1)
	var inner net.Dialer
	return inner.DialContext(ctx, network, address)
}

type waitResolver struct {
	started <-chan struct{}
	v4      []string
	v6      []string
}

func (r waitResolver) Lookup(ctx context.Context, _ string, qtype dns.RRType) dns.Answer {
	if qtype == dns.TypeA && r.started != nil {
		select {
		case <-r.started:
		case <-ctx.Done():
			return dns.Answer{Class: dns.ClassTimeout, Err: ctx.Err(), Resolver: "fake"}
		}
	}
	ips := r.v4
	if qtype == dns.TypeAAAA {
		ips = r.v6
	}
	if len(ips) == 0 {
		return dns.Answer{Class: dns.ClassNodata, RCode: "NOERROR", Resolver: "fake"}
	}
	addrs := make([]dns.Address, len(ips))
	for i, ip := range ips {
		addrs[i] = dns.Address{IP: ip}
	}
	return dns.Answer{Addrs: addrs, Class: dns.ClassOK, RCode: "NOERROR", Resolver: "fake"}
}
