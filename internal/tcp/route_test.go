package tcp

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

func TestNoLocalIPv6Route(t *testing.T) {
	t.Parallel()
	const v4 = "192.0.2.10"
	const v6 = "2001:db8::10"
	const v6b = "2001:db8::11"
	tests := []struct {
		name    string
		raw     string
		dns     check.Status
		v4      []string
		v6      []string
		route   *bool
		v4err   error
		v6err   error
		status  check.Status
		code    string
		summary string
		winner  string
		dialV6  bool
		probed  bool
	}{
		{
			name: "no route and ipv4 connects",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v4: []string{v4}, v6: []string{v6, v6b}, route: boolPtr(false),
			status: check.StatusPass, code: "tcp.ok", winner: FamilyV4,
			summary: "IPv4 reachable (0ms), IPv6 not tried (" + v6 + ", " + v6b + ") because this host has no IPv6 route",
			probed:  true,
		},
		{
			name: "no route and only aaaa",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v6: []string{v6}, route: boolPtr(false),
			status: check.StatusFail, code: CodeNoLocalIPv6,
			summary: "IPv6 not tried (" + v6 + ") because this host has no IPv6 route",
			probed:  true,
		},
		{
			name: "no route and ipv6 literal",
			raw:  "https://[2001:db8::10]/", dns: check.StatusSkip,
			route:  boolPtr(false),
			status: check.StatusFail, code: CodeNoLocalIPv6,
			summary: "IPv6 not tried (2001:db8::10) because this host has no IPv6 route",
			probed:  true,
		},
		{
			name: "no route and ipv4 refused",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v4: []string{v4}, v6: []string{v6}, route: boolPtr(false), v4err: refusedErr(),
			status: check.StatusFail, code: "tcp.refused",
			summary: "IPv4 connection refused, IPv6 not tried (" + v6 + ") because this host has no IPv6 route",
			probed:  true,
		},
		{
			name: "route exists and ipv6 times out",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v4: []string{v4}, v6: []string{v6}, route: boolPtr(true), v6err: context.DeadlineExceeded,
			status: check.StatusWarn, code: "tcp.v6_timeout", winner: FamilyV4,
			summary: "IPv6 timed out, IPv4 reachable (0ms)",
			dialV6:  true, probed: true,
		},
		{
			name: "nil probe still dials",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v4: []string{v4}, v6: []string{v6}, v6err: context.DeadlineExceeded,
			status: check.StatusWarn, code: "tcp.v6_timeout", winner: FamilyV4,
			summary: "IPv6 timed out, IPv4 reachable (0ms)",
			dialV6:  true,
		},
		{
			name: "loopback is dialed without a global route",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v6: []string{"::1"}, route: boolPtr(false),
			status: check.StatusPass, code: "tcp.ok", winner: FamilyV6,
			summary: "IPv6 reachable (0ms)",
			dialV6:  true,
		},
		{
			name: "unique local is dialed without a global route",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v6: []string{"fdad:9::10"}, route: boolPtr(false),
			status: check.StatusPass, code: "tcp.ok", winner: FamilyV6,
			summary: "IPv6 reachable (0ms)",
			dialV6:  true,
		},
		{
			name: "no ipv6 address does not probe",
			raw:  "https://example.com/v1", dns: check.StatusPass,
			v4: []string{v4}, route: boolPtr(false),
			status: check.StatusPass, code: "tcp.ok", winner: FamilyV4,
			summary: "IPv4 reachable (0ms)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tgt := mustParse(t, tt.raw)
			d := &fakeDialer{spec: map[string]dialBehavior{}}
			if len(tt.v4) > 0 {
				arm(d, FamilyV4, tt.v4[0], tgt.Port, tt.v4err)
			}
			v6 := tt.v6
			if tgt.IPLiteral && tgt.IP != nil && tgt.IP.To4() == nil {
				v6 = []string{tgt.IP.String()}
			}
			if len(v6) > 0 {
				arm(d, FamilyV6, v6[0], tgt.Port, tt.v6err)
			}
			probes := 0
			c := newFrozen(tgt, dnsResult(tt.dns, tt.v4, tt.v6), d)
			if tt.route != nil {
				want := *tt.route
				c.SetRoute(func(context.Context) bool {
					probes++
					return want
				})
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			got := c.Run(ctx)
			t.Cleanup(func() { _ = c.Close() })
			if got.Status != tt.status || got.Code != tt.code || got.Summary != tt.summary {
				t.Fatalf("got %s %s %q\nwant %s %s %q", got.Status, got.Code, got.Summary, tt.status, tt.code, tt.summary)
			}
			if tt.status == check.StatusPass && got.Err != nil {
				t.Fatalf("err %v", got.Err)
			}
			det := detOf(t, got)
			if det.Winner != tt.winner {
				t.Fatalf("winner %s, want %s", det.Winner, tt.winner)
			}
			wantProbes := 0
			if tt.probed {
				wantProbes = 1
			}
			if probes != wantProbes {
				t.Fatalf("probed %d times, want %d", probes, wantProbes)
			}
			saw6 := false
			for _, call := range d.Calls() {
				if call.network == "tcp6" {
					saw6 = true
				}
			}
			if saw6 != tt.dialV6 {
				t.Fatalf("ipv6 dialed=%v, want %v; calls %+v", saw6, tt.dialV6, d.Calls())
			}
		})
	}
}

func TestProbeIPv6RouteCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ProbeIPv6Route(ctx) {
		t.Fatal("cancelled probe reported a route")
	}
}

func boolPtr(v bool) *bool { return &v }

func TestGlobalDest(t *testing.T) {
	t.Parallel()
	if !globalDest(net.JoinHostPort("2001:db8::1", "443")) {
		t.Fatal("documentation prefix")
	}
	if globalDest(net.JoinHostPort("::1", "443")) || globalDest(net.JoinHostPort("fdad:9::1", "443")) {
		t.Fatal("local addresses")
	}
	if globalDest("192.0.2.10:443") {
		t.Fatal("ipv4")
	}
}
