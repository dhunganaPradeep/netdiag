package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"golang.org/x/net/dns/dnsmessage"
)

func TestLookupOutcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		kind    string
		status  check.Status
		summary string
		class   string
		v4      []Address
		v6      []Address
	}{
		{
			name: "nxdomain", kind: "nxdomain", status: check.StatusFail,
			summary: "NXDOMAIN: name does not exist", class: ClassNXDOMAIN,
		},
		{
			name: "nodata", kind: "nodata", status: check.StatusFail,
			summary: "NODATA: name has no address records", class: ClassNodata,
		},
		{
			name: "servfail", kind: "servfail", status: check.StatusFail,
			summary: "DNS server returned SERVFAIL", class: ClassServfail,
		},
		{
			name: "refused", kind: "refused", status: check.StatusFail,
			summary: "DNS server returned REFUSED", class: ClassServfail,
		},
		{
			name: "timeout", kind: "timeout", status: check.StatusFail,
			summary: "DNS lookup timed out", class: ClassTimeout,
		},
		{
			name: "network", kind: "network", status: check.StatusFail,
			summary: "network error talking to the DNS resolver", class: ClassNetwork,
		},
		{
			name: "a only", kind: "a-only", status: check.StatusPass,
			summary: "A record resolved; no AAAA record", class: ClassOK,
			v4: []Address{withTTL("192.0.2.10", 60)},
		},
		{
			name: "aaaa only", kind: "aaaa-only", status: check.StatusPass,
			summary: "AAAA record resolved; no A record", class: ClassOK,
			v6: []Address{withTTL("2001:db8::10", 60)},
		},
		{
			name: "dual stack", kind: "dual", status: check.StatusPass,
			summary: "A and AAAA records resolved", class: ClassOK,
			v4: []Address{withTTL("192.0.2.1", 10), withTTL("192.0.2.2", 20)},
			v6: []Address{withTTL("2001:db8::10", 30)},
		},
		{
			name: "aaaa timeout", kind: "aaaa-timeout", status: check.StatusWarn,
			summary: "A record resolved; AAAA lookup timed out", class: ClassOK,
			v4: []Address{withTTL("192.0.2.10", 60)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
				return replyKind(tt.kind, name, qtype, id)
			}}
			got := runWith(t, "https://example.com/v1", nil, ex)
			if got.Status != tt.status || got.Summary != tt.summary {
				t.Fatalf("status %s %q, want %s %q", got.Status, got.Summary, tt.status, tt.summary)
			}
			if tt.status == check.StatusPass && got.Err != nil {
				t.Fatalf("err = %v", got.Err)
			}
			if tt.status != check.StatusPass && got.Err == nil {
				t.Fatal("expected phase error")
			}
			if tt.kind == "timeout" && !errors.Is(got.Err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want deadline", got.Err)
			}
			d := detOf(t, got)
			if d.QueriedName != "example.com" {
				t.Fatalf("queried %q", d.QueriedName)
			}
			if len(d.Queries) != 2 || d.Queries[0].Type != "A" || d.Queries[1].Type != "AAAA" {
				t.Fatalf("queries %+v", d.Queries)
			}
			assertAddrs(t, d.Addresses.V4, tt.v4)
			assertAddrs(t, d.Addresses.V6, tt.v6)
			if tt.class == ClassOK && tt.kind != "aaaa-timeout" {
				if d.Queries[0].Class != ClassOK && d.Queries[1].Class != ClassOK {
					t.Fatalf("classes %s %s", d.Queries[0].Class, d.Queries[1].Class)
				}
			}
			switch tt.kind {
			case "nxdomain", "nodata", "servfail", "refused", "timeout", "network":
				if d.Queries[0].Class != tt.class || d.Queries[1].Class != tt.class {
					t.Fatalf("classes %s %s, want %s", d.Queries[0].Class, d.Queries[1].Class, tt.class)
				}
			case "a-only":
				if d.Queries[0].Class != ClassOK || d.Queries[1].Class != ClassNodata {
					t.Fatalf("classes %s %s", d.Queries[0].Class, d.Queries[1].Class)
				}
				if d.Queries[0].RCode != "NOERROR" || d.Queries[1].RCode != "NOERROR" {
					t.Fatalf("rcodes %s %s", d.Queries[0].RCode, d.Queries[1].RCode)
				}
			case "aaaa-only":
				if d.Queries[0].Class != ClassNodata || d.Queries[1].Class != ClassOK {
					t.Fatalf("classes %s %s", d.Queries[0].Class, d.Queries[1].Class)
				}
			case "dual":
				if d.Queries[0].Class != ClassOK || d.Queries[1].Class != ClassOK {
					t.Fatalf("classes %s %s", d.Queries[0].Class, d.Queries[1].Class)
				}
			case "aaaa-timeout":
				if d.Queries[0].Class != ClassOK || d.Queries[1].Class != ClassTimeout {
					t.Fatalf("classes %s %s", d.Queries[0].Class, d.Queries[1].Class)
				}
			}
			if tt.kind != "timeout" && tt.kind != "network" && tt.kind != "aaaa-timeout" {
				if d.Resolver != "192.0.2.53:53" {
					t.Fatalf("resolver %q", d.Resolver)
				}
			}
		})
	}
}

func TestCNAME(t *testing.T) {
	t.Parallel()
	t.Run("chain", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			if name == "example.com" {
				return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
					cnameRR(name, "www.example.com", 30),
				}), nil
			}
			if qtype == dnsmessage.TypeA {
				return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
					aRR(name, "192.0.2.10", 60),
				}), nil
			}
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				aaaaRR(name, "2001:db8::10", 60),
			}), nil
		}}
		got := runWith(t, "https://example.com", nil, ex)
		if got.Status != check.StatusPass || got.Summary != "A and AAAA records resolved" {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		d := detOf(t, got)
		if strings.Join(d.CNAMEChain, ",") != "www.example.com" {
			t.Fatalf("chain %v", d.CNAMEChain)
		}
		assertAddrs(t, d.Addresses.V4, []Address{withTTL("192.0.2.10", 60)})
		if len(ex.Calls()) != 4 {
			t.Fatalf("calls %d, want 4 (follow both families)", len(ex.Calls()))
		}
	})
	t.Run("one packet", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			if qtype == dnsmessage.TypeA {
				return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
					cnameRR(name, "www.example.com", 30),
					aRR("www.example.com", "192.0.2.10", 60),
				}), nil
			}
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				cnameRR(name, "www.example.com", 30),
				aaaaRR("www.example.com", "2001:db8::10", 60),
			}), nil
		}}
		got := runWith(t, "https://example.com", nil, ex)
		d := detOf(t, got)
		if got.Status != check.StatusPass || strings.Join(d.CNAMEChain, ",") != "www.example.com" {
			t.Fatalf("%s chain %v", got.Summary, d.CNAMEChain)
		}
		if len(ex.Calls()) != 2 {
			t.Fatalf("calls %d, want 2 (no follow-up query)", len(ex.Calls()))
		}
	})
	t.Run("loop", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				cnameRR("example.com", "loop.example.com", 30),
				cnameRR("loop.example.com", "example.com", 30),
			}), nil
		}}
		got := runWith(t, "https://example.com", nil, ex)
		if got.Status != check.StatusFail || got.Summary != "CNAME loop" {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		d := detOf(t, got)
		if d.Queries[0].Class != ClassCNAMELoop || len(d.Addresses.V4) != 0 {
			t.Fatalf("details %+v", d)
		}
	})
	t.Run("limit", func(t *testing.T) {
		t.Parallel()
		hops := make([]string, 9)
		for i := range hops {
			hops[i] = strings.Repeat("a", i+1) + ".example.com"
		}
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, cnameChain("example.com", hops, 10)), nil
		}}
		got := runWith(t, "https://example.com", nil, ex)
		if got.Status != check.StatusFail || got.Summary != "CNAME chain exceeded 8 hops" {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		d := detOf(t, got)
		if len(d.CNAMEChain) != 8 || d.Queries[0].Class != ClassCNAMELimit {
			t.Fatalf("chain %d class %s", len(d.CNAMEChain), d.Queries[0].Class)
		}
	})
	t.Run("eight hops still resolve", func(t *testing.T) {
		t.Parallel()
		hops := make([]string, 8)
		for i := range hops {
			hops[i] = strings.Repeat("b", i+1) + ".example.com"
		}
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			rrs := cnameChain("example.com", hops, 10)
			if qtype == dnsmessage.TypeA {
				rrs = append(rrs, aRR(hops[len(hops)-1], "192.0.2.8", 15))
			} else {
				rrs = append(rrs, aaaaRR(hops[len(hops)-1], "2001:db8::8", 15))
			}
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, rrs), nil
		}}
		got := runWith(t, "https://example.com", nil, ex)
		if got.Status != check.StatusPass {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		d := detOf(t, got)
		if len(d.CNAMEChain) != 8 {
			t.Fatalf("chain %v", d.CNAMEChain)
		}
		assertAddrs(t, d.Addresses.V4, []Address{withTTL("192.0.2.8", 15)})
	})
}

func TestTruncatedUDPRetriesTCP(t *testing.T) {
	t.Parallel()
	ex := &script{fn: func(network, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
		if network == "udp" {
			if qtype == dnsmessage.TypeA {
				return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, true, []dnsmessage.Resource{
					aRR(name, "192.0.2.1", 1),
				}), nil
			}
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, true, []dnsmessage.Resource{
				aaaaRR(name, "2001:db8::1", 1),
			}), nil
		}
		if qtype == dnsmessage.TypeA {
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				aRR(name, "192.0.2.50", 40),
			}), nil
		}
		return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
			aaaaRR(name, "2001:db8::50", 40),
		}), nil
	}}
	got := runWith(t, "https://example.com", nil, ex)
	if got.Status != check.StatusPass {
		t.Fatalf("%s %s err %v", got.Status, got.Summary, got.Err)
	}
	d := detOf(t, got)
	assertAddrs(t, d.Addresses.V4, []Address{withTTL("192.0.2.50", 40)})
	assertAddrs(t, d.Addresses.V6, []Address{withTTL("2001:db8::50", 40)})
	if !sawUDPthenTCP(ex.Calls(), dnsmessage.TypeA) || !sawUDPthenTCP(ex.Calls(), dnsmessage.TypeAAAA) {
		t.Fatalf("calls %+v", ex.Calls())
	}
	udp := map[dnsmessage.Type]int{}
	for _, c := range ex.Calls() {
		if c.network == "udp" {
			udp[c.qtype]++
		}
	}
	if udp[dnsmessage.TypeA] != 1 || udp[dnsmessage.TypeAAAA] != 1 {
		t.Fatalf("truncated UDP was resent: %+v", ex.Calls())
	}
}

func TestUDPRetry(t *testing.T) {
	t.Parallel()
	t.Run("dropped then answered", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		seen := map[dnsmessage.Type]int{}
		ex := &script{fn: func(network, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			if network != "udp" {
				return nil, errors.New("unexpected " + network)
			}
			mu.Lock()
			seen[qtype]++
			n := seen[qtype]
			mu.Unlock()
			if n == 1 {
				return nil, context.DeadlineExceeded
			}
			return replyKind("dual", name, qtype, id)
		}}
		got := runWith(t, "https://example.com", nil, ex)
		if got.Status != check.StatusPass {
			t.Fatalf("%s %s %v", got.Status, got.Summary, got.Err)
		}
		d := detOf(t, got)
		assertAddrs(t, d.Addresses.V4, []Address{withTTL("192.0.2.1", 10), withTTL("192.0.2.2", 20)})
		assertAddrs(t, d.Addresses.V6, []Address{withTTL("2001:db8::10", 30)})
		if len(ex.Calls()) != 4 {
			t.Fatalf("calls %d, want 4 (one resend per family): %+v", len(ex.Calls()), ex.Calls())
		}
		for _, c := range ex.Calls() {
			if c.network != "udp" {
				t.Fatalf("network %s", c.network)
			}
		}
	})
	t.Run("parent deadline does not resend", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		ex := &script{fn: func(string, string, string, dnsmessage.Type, uint16) ([]byte, error) {
			cancel()
			return nil, context.Canceled
		}}
		r, err := newStub([]string{"192.0.2.53:53"}, ex)
		if err != nil {
			t.Fatal(err)
		}
		ans := r.Lookup(ctx, "example.com", TypeA)
		if ans.Class != ClassTimeout || len(ex.Calls()) != 1 {
			t.Fatalf("class %s calls %d", ans.Class, len(ex.Calls()))
		}
		if !errors.Is(ans.Err, context.Canceled) {
			t.Fatalf("err %v", ans.Err)
		}
	})
	t.Run("network error does not resend", func(t *testing.T) {
		t.Parallel()
		servers := []string{"192.0.2.1:53", "192.0.2.2:53"}
		ex := &script{fn: func(_, addr, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			if addr == "192.0.2.1:53" {
				return nil, &net.OpError{Op: "dial", Net: "udp", Err: errors.New("connection refused")}
			}
			return replyKind("dual", name, qtype, id)
		}}
		got := runWith(t, "https://example.com", servers, ex)
		if got.Status != check.StatusPass {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		var first, second int
		for _, c := range ex.Calls() {
			switch c.addr {
			case "192.0.2.1:53":
				first++
			case "192.0.2.2:53":
				second++
			}
		}
		if first != 2 || second != 2 {
			t.Fatalf("server calls first %d second %d, %+v", first, second, ex.Calls())
		}
	})
}

func TestUDPFirstContextUsesHalf(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	child, childCancel := udpFirstContext(ctx)
	if childCancel == nil {
		t.Fatal("expected a child deadline")
	}
	defer childCancel()
	parentDL, ok := ctx.Deadline()
	if !ok {
		t.Fatal("parent deadline")
	}
	childDL, ok := child.Deadline()
	if !ok || !childDL.Before(parentDL) {
		t.Fatalf("child %s parent %s", childDL, parentDL)
	}
	same, sameCancel := udpFirstContext(context.Background())
	if sameCancel != nil || same != context.Background() {
		t.Fatal("context without a deadline")
	}
	expired, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expCancel()
	again, againCancel := udpFirstContext(expired)
	if againCancel != nil || again != expired {
		t.Fatal("expired context should not grow a child")
	}
}

func TestIPLiteralSkips(t *testing.T) {
	t.Parallel()
	tests := []string{
		"https://192.0.2.10/x",
		"https://[2001:db8::7]/",
	}
	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			var n atomic.Int32
			r := Resolver(&countResolver{n: &n})
			got := New(mustParse(t, raw), r).Run(context.Background())
			if got.Status != check.StatusSkip || got.Summary != "skipped: target is an IP literal" || got.Err != nil {
				t.Fatalf("%s %s %v", got.Status, got.Summary, got.Err)
			}
			if n.Load() != 0 {
				t.Fatalf("lookups %d", n.Load())
			}
			d := detOf(t, got)
			if d.Reason != ReasonIPLiteral || len(d.Queries) != 0 {
				t.Fatalf("details %+v", d)
			}
		})
	}
}

func TestRunCancelledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var n atomic.Int32
	got := New(mustParse(t, "https://example.com"), &countResolver{n: &n}).Run(ctx)
	if got.Status != check.StatusFail || got.Summary != "DNS lookup timed out" {
		t.Fatalf("%s %s", got.Status, got.Summary)
	}
	if n.Load() != 0 {
		t.Fatalf("lookups %d", n.Load())
	}
	if !errors.Is(got.Err, context.Canceled) {
		t.Fatalf("err %v", got.Err)
	}
}

func TestStubHonorsCancelledContext(t *testing.T) {
	t.Parallel()
	ex := &script{fn: func(_, _, _ string, _ dnsmessage.Type, _ uint16) ([]byte, error) {
		return nil, errors.New("should not be called")
	}}
	r, err := newStub([]string{"192.0.2.53:53"}, ex)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ans := r.Lookup(ctx, "example.com", TypeA)
	if ans.Class != ClassTimeout || len(ex.Calls()) != 0 {
		t.Fatalf("class %s calls %d", ans.Class, len(ex.Calls()))
	}
}

func TestNameserverFailover(t *testing.T) {
	t.Parallel()
	servers := []string{"192.0.2.1:53", "192.0.2.2:53"}
	t.Run("timeout then success", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, addr, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			if addr == "192.0.2.1:53" {
				return nil, context.DeadlineExceeded
			}
			return replyKind("dual", name, qtype, id)
		}}
		got := runWith(t, "https://example.com", servers, ex)
		if got.Status != check.StatusPass {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		d := detOf(t, got)
		if d.Resolver != "192.0.2.2:53" {
			t.Fatalf("resolver %q", d.Resolver)
		}
		var first, second int
		for _, c := range ex.Calls() {
			switch c.addr {
			case "192.0.2.1:53":
				first++
			case "192.0.2.2:53":
				second++
			}
		}
		// Each family times out once, resends once, then the next server answers.
		if first != 4 || second != 2 {
			t.Fatalf("server calls first %d second %d, %+v", first, second, ex.Calls())
		}
	})
	t.Run("servfail does not fail over", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			return replyKind("servfail", name, qtype, id)
		}}
		got := runWith(t, "https://example.com", servers, ex)
		if got.Status != check.StatusFail || got.Summary != "DNS server returned SERVFAIL" {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		for _, c := range ex.Calls() {
			if c.addr != "192.0.2.1:53" {
				t.Fatalf("called %s", c.addr)
			}
		}
	})
}

func TestConcurrentFamilies(t *testing.T) {
	t.Parallel()
	inner := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
		return replyKind("dual", name, qtype, id)
	}}
	g := &gate{release: make(chan struct{}), inner: inner}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := newStub([]string{"192.0.2.53:53"}, g)
	if err != nil {
		t.Fatal(err)
	}
	got := New(mustParse(t, "https://example.com"), r).Run(ctx)
	if got.Status != check.StatusPass {
		t.Fatalf("%s %s (A and AAAA did not overlap)", got.Status, got.Summary)
	}
}

func TestDegradedSystemResolver(t *testing.T) {
	t.Parallel()
	t.Run("a only", func(t *testing.T) {
		t.Parallel()
		c, err := newCheck(mustParse(t, "https://example.com"), "windows", SystemOptions{
			lookup: func(_ context.Context, network, host string) ([]net.IP, error) {
				if network == "ip4" {
					return []net.IP{net.ParseIP("192.0.2.9")}, nil
				}
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		got := c.Run(context.Background())
		if got.Status != check.StatusPass || got.Summary != "A record resolved; no AAAA record" {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		d := detOf(t, got)
		if !d.Degraded || d.Note == "" || d.Queries[1].Class != ClassDegradedNotFound {
			t.Fatalf("details %+v", d)
		}
		if len(d.Addresses.V4) != 1 || d.Addresses.V4[0].TTL != nil || d.Addresses.V4[0].IP != "192.0.2.9" {
			t.Fatalf("v4 %+v", d.Addresses.V4)
		}
		if len(d.CNAMEChain) != 0 {
			t.Fatalf("chain %v", d.CNAMEChain)
		}
	})
	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		c, err := newCheck(mustParse(t, "https://example.com"), "windows", SystemOptions{
			lookup: func(context.Context, string, string) ([]net.IP, error) {
				return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		got := c.Run(context.Background())
		if got.Status != check.StatusFail || got.Summary != "name not found; classification degraded" {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
	})
}

func TestClassifySystemError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "nxdomain collapsed", err: &net.DNSError{Err: "no such host", IsNotFound: true}, want: ClassDegradedNotFound},
		{name: "servfail", err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}, want: ClassServfail},
		{name: "timeout flag", err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}, want: ClassTimeout},
		{name: "deadline", err: context.DeadlineExceeded, want: ClassTimeout},
		{name: "refused socket", err: &net.OpError{Op: "dial", Net: "udp", Err: errors.New("connection refused")}, want: ClassNetwork},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := classifySystemError(tt.err); got != tt.want {
				t.Fatalf("classify %s, want %s", got, tt.want)
			}
		})
	}
}

func TestNewSystemResolvConf(t *testing.T) {
	t.Parallel()
	t.Run("file", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "resolv.conf")
		if err := os.WriteFile(path, []byte("nameserver 192.0.2.53\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			return replyKind("dual", name, qtype, id)
		}}
		c, err := newCheck(mustParse(t, "https://example.com"), "linux", SystemOptions{ResolvConf: path, ex: ex})
		if err != nil {
			t.Fatal(err)
		}
		got := c.Run(context.Background())
		if got.Status != check.StatusPass {
			t.Fatalf("%s %s", got.Status, got.Summary)
		}
		if detOf(t, got).Resolver != "192.0.2.53:53" {
			t.Fatalf("resolver %+v", detOf(t, got).Resolver)
		}
	})
	t.Run("missing file uses defaults", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			return replyKind("a-only", name, qtype, id)
		}}
		c, err := newCheck(mustParse(t, "https://example.com"), "linux", SystemOptions{
			ResolvConf: filepath.Join(t.TempDir(), "missing.conf"),
			ex:         ex,
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Run(context.Background())
		if len(ex.Calls()) == 0 || ex.Calls()[0].addr != "127.0.0.1:53" {
			t.Fatalf("calls %+v", ex.Calls())
		}
	})
	t.Run("server flag skips file", func(t *testing.T) {
		t.Parallel()
		ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
			return replyKind("dual", name, qtype, id)
		}}
		c, err := newCheck(mustParse(t, "https://example.com"), "linux", SystemOptions{
			Server:     "192.0.2.8",
			ResolvConf: filepath.Join(t.TempDir(), "missing.conf"),
			ex:         ex,
		})
		if err != nil {
			t.Fatal(err)
		}
		got := c.Run(context.Background())
		if detOf(t, got).Resolver != "192.0.2.8:53" {
			t.Fatalf("resolver %s", detOf(t, got).Resolver)
		}
	})
	t.Run("windows is degraded", func(t *testing.T) {
		t.Parallel()
		c, err := newCheck(mustParse(t, "https://example.com"), "windows", SystemOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !c.degraded {
			t.Fatal("windows resolver was not marked degraded")
		}
	})
}

func TestParseResolv(t *testing.T) {
	t.Parallel()
	text := "# comment\n\n; also\nnameserver 192.0.2.1\nnameserver dns.example\nnameserver 2001:db8::1\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n"
	got := parseResolv(text)
	want := []string{"192.0.2.1:53", "[2001:db8::1]:53", "192.0.2.2:53"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("servers %v, want %v", got, want)
	}
}

func TestParseServer(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "192.0.2.53", want: "192.0.2.53:53"},
		{in: " 192.0.2.53:5353 ", want: "192.0.2.53:5353"},
		{in: "[2001:db8::53]", want: "[2001:db8::53]:53"},
		{in: "[2001:db8::53]:5353", want: "[2001:db8::53]:5353"},
		{in: "2001:db8::53", want: "[2001:db8::53]:53"},
		{in: "2001:db8::53:53", want: "[2001:db8::53:53]:53"},
		{in: "dns.example", wantErr: true},
		{in: "", wantErr: true},
		{in: "192.0.2.53:0", wantErr: true},
		{in: "192.0.2.53:99999", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, err := ParseServer(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseServer(%q) = %s", tt.in, got)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("ParseServer(%q) = %s, %v; want %s", tt.in, got, err, tt.want)
			}
		})
	}
	if err := ValidateServer(""); err != nil {
		t.Fatal(err)
	}
}

func TestAttemptBudget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		remaining time.Duration
		left      int
		want      time.Duration
	}{
		{remaining: 3 * time.Second, left: 3, want: time.Second},
		{remaining: 3 * time.Second, left: 1, want: 3 * time.Second},
		{remaining: 0, left: 2, want: 0},
		{remaining: -time.Millisecond, left: 2, want: 0},
		{remaining: -time.Millisecond, left: 1, want: 0},
	}
	for _, tt := range tests {
		if got := attemptBudget(tt.remaining, tt.left); got != tt.want {
			t.Fatalf("attemptBudget(%s, %d) = %s, want %s", tt.remaining, tt.left, got, tt.want)
		}
	}
}

func TestDetailsJSON(t *testing.T) {
	t.Parallel()
	ex := &script{fn: func(_, _, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
		return replyKind("dual", name, qtype, id)
	}}
	got := runWith(t, "https://example.com", nil, ex)
	raw, err := json.Marshal(detOf(t, got))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"addresses", "cname_chain", "resolver", "queries", "queried_name"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing %s in %s", key, raw)
		}
	}
	addrs, _ := m["addresses"].(map[string]any)
	v4, _ := addrs["v4"].([]any)
	if len(v4) != 2 {
		t.Fatalf("v4 %v", addrs["v4"])
	}
	first, _ := v4[0].(map[string]any)
	if first["ip"] != "192.0.2.1" || first["ttl"] != float64(10) {
		t.Fatalf("first address %v", first)
	}
}

func replyKind(kind, name string, qtype dnsmessage.Type, id uint16) ([]byte, error) {
	switch kind {
	case "nxdomain":
		return mustPack(id, name, qtype, dnsmessage.RCodeNameError, false, nil), nil
	case "nodata":
		return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, nil), nil
	case "servfail":
		return mustPack(id, name, qtype, dnsmessage.RCodeServerFailure, false, nil), nil
	case "refused":
		return mustPack(id, name, qtype, dnsmessage.RCodeRefused, false, nil), nil
	case "timeout":
		return nil, context.DeadlineExceeded
	case "network":
		return nil, errors.New("connection refused")
	case "a-only":
		if qtype == dnsmessage.TypeA {
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				aRR(name, "192.0.2.10", 60),
			}), nil
		}
		return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, nil), nil
	case "aaaa-only":
		if qtype == dnsmessage.TypeAAAA {
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				aaaaRR(name, "2001:db8::10", 60),
			}), nil
		}
		return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, nil), nil
	case "dual":
		if qtype == dnsmessage.TypeA {
			return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
				aRR(name, "192.0.2.1", 10),
				aRR(name, "192.0.2.1", 99),
				aRR(name, "192.0.2.2", 20),
			}), nil
		}
		return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
			aaaaRR(name, "2001:db8::10", 30),
		}), nil
	case "aaaa-timeout":
		if qtype == dnsmessage.TypeAAAA {
			return nil, context.DeadlineExceeded
		}
		return mustPack(id, name, qtype, dnsmessage.RCodeSuccess, false, []dnsmessage.Resource{
			aRR(name, "192.0.2.10", 60),
		}), nil
	default:
		return nil, errors.New("unknown fixture " + kind)
	}
}

type wireCall struct {
	network string
	addr    string
	name    string
	qtype   dnsmessage.Type
}

type script struct {
	mu    sync.Mutex
	calls []wireCall
	fn    func(network, addr, name string, qtype dnsmessage.Type, id uint16) ([]byte, error)
}

func (s *script) Exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, name, qtype, err := queryOfWire(query)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.calls = append(s.calls, wireCall{network: network, addr: addr, name: name, qtype: qtype})
	s.mu.Unlock()
	return s.fn(network, addr, name, qtype, id)
}

func (s *script) Calls() []wireCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]wireCall, len(s.calls))
	copy(out, s.calls)
	return out
}

type gate struct {
	mu      sync.Mutex
	n       int
	release chan struct{}
	inner   Exchanger
}

func (g *gate) Exchange(ctx context.Context, network, addr string, query []byte) ([]byte, error) {
	g.mu.Lock()
	g.n++
	if g.n == 2 {
		close(g.release)
	}
	g.mu.Unlock()
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return g.inner.Exchange(ctx, network, addr, query)
}

type countResolver struct {
	n *atomic.Int32
}

func (c *countResolver) Lookup(context.Context, string, RRType) Answer {
	c.n.Add(1)
	return Answer{Class: ClassNXDOMAIN, RCode: "NXDOMAIN"}
}

func runWith(t *testing.T, raw string, servers []string, ex Exchanger) check.Result {
	t.Helper()
	if len(servers) == 0 {
		servers = []string{"192.0.2.53:53"}
	}
	r, err := newStub(servers, ex)
	if err != nil {
		t.Fatal(err)
	}
	return New(mustParse(t, raw), r).Run(context.Background())
}

func mustParse(t *testing.T, raw string) target.Target {
	t.Helper()
	tgt, err := target.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return tgt
}

func detOf(t *testing.T, res check.Result) Details {
	t.Helper()
	d, ok := res.Details.(Details)
	if !ok {
		t.Fatalf("details %T", res.Details)
	}
	return d
}

func assertAddrs(t *testing.T, got, want []Address) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("addrs %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i].IP != want[i].IP {
			t.Fatalf("ip[%d] = %s, want %s", i, got[i].IP, want[i].IP)
		}
		switch {
		case got[i].TTL == nil && want[i].TTL == nil:
		case got[i].TTL == nil || want[i].TTL == nil || *got[i].TTL != *want[i].TTL:
			t.Fatalf("ttl[%d] = %v, want %v", i, got[i].TTL, want[i].TTL)
		}
	}
}

func sawUDPthenTCP(calls []wireCall, qtype dnsmessage.Type) bool {
	sawUDP := false
	for _, c := range calls {
		if c.qtype != qtype {
			continue
		}
		if c.network == "udp" {
			sawUDP = true
		}
		if c.network == "tcp" && sawUDP {
			return true
		}
	}
	return false
}

func queryOfWire(raw []byte) (uint16, string, dnsmessage.Type, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return 0, "", 0, err
	}
	if len(msg.Questions) != 1 {
		return 0, "", 0, errors.New("dns query: want one question")
	}
	q := msg.Questions[0]
	return msg.ID, normName(q.Name.String()), q.Type, nil
}

func mustPack(id uint16, qname string, qtype dnsmessage.Type, rcode dnsmessage.RCode, truncated bool, answers []dnsmessage.Resource) []byte {
	raw, err := packReply(id, qname, qtype, rcode, truncated, answers)
	if err != nil {
		panic(err)
	}
	return raw
}

func packReply(id uint16, qname string, qtype dnsmessage.Type, rcode dnsmessage.RCode, truncated bool, answers []dnsmessage.Resource) ([]byte, error) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 id,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
			Truncated:          truncated,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{{
			Name:  dnsName(qname),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
		Answers: answers,
	}
	return msg.Pack()
}

func cnameChain(from string, hops []string, ttl uint32) []dnsmessage.Resource {
	var out []dnsmessage.Resource
	cur := from
	for _, next := range hops {
		out = append(out, cnameRR(cur, next, ttl))
		cur = next
	}
	return out
}

func cnameRR(owner, targetName string, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  dnsName(owner),
			Type:  dnsmessage.TypeCNAME,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		Body: &dnsmessage.CNAMEResource{CNAME: dnsName(targetName)},
	}
}

func aRR(owner, ip string, ttl uint32) dnsmessage.Resource {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		panic("bad A " + ip)
	}
	var a [4]byte
	copy(a[:], v4)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  dnsName(owner),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		Body: &dnsmessage.AResource{A: a},
	}
}

func aaaaRR(owner, ip string, ttl uint32) dnsmessage.Resource {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		panic("bad AAAA " + ip)
	}
	var a [16]byte
	copy(a[:], parsed.To16())
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  dnsName(owner),
			Type:  dnsmessage.TypeAAAA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		Body: &dnsmessage.AAAAResource{AAAA: a},
	}
}

func dnsName(s string) dnsmessage.Name {
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	n, err := dnsmessage.NewName(s)
	if err != nil {
		panic(err)
	}
	return n
}
