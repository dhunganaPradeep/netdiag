package tcp

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

func TestEveryAddress(t *testing.T) {
	t.Parallel()
	const a, b, c3 = "192.0.2.1", "192.0.2.2", "192.0.2.3"
	const x, y = "2001:db8::1", "2001:db8::2"
	tests := []struct {
		name    string
		v4, v6  []string
		errs    map[string]error
		only    string
		status  check.Status
		code    string
		summary string
	}{
		{
			name: "all connect", v4: []string{a, b, c3},
			status: check.StatusPass, code: "tcp.ok",
			summary: "IPv4 reachable on all 3 addresses (0ms)",
		},
		{
			name: "one refuses", v4: []string{a, b, c3}, errs: map[string]error{b: refusedErr()},
			status: check.StatusWarn, code: "tcp.partial",
			summary: "IPv4 reachable on 2 of 3 addresses (0ms), 192.0.2.2 connection refused",
		},
		{
			name: "first refuses and the second carries the check", v4: []string{a, b}, errs: map[string]error{a: refusedErr()},
			status: check.StatusWarn, code: "tcp.partial",
			summary: "IPv4 reachable on 1 of 2 addresses (0ms), 192.0.2.1 connection refused",
		},
		{
			name: "two fail", v4: []string{a, b, c3}, errs: map[string]error{a: refusedErr(), b: refusedErr()},
			status: check.StatusWarn, code: "tcp.partial",
			summary: "IPv4 reachable on 1 of 3 addresses (0ms), 192.0.2.1 connection refused and 1 more failed",
		},
		{
			name: "whole family times out", v4: []string{a}, v6: []string{x, y},
			errs:   map[string]error{x: context.DeadlineExceeded, y: context.DeadlineExceeded},
			status: check.StatusWarn, code: "tcp.v6_timeout",
			summary: "IPv6 timed out on both addresses, IPv4 reachable (0ms)",
		},
		{
			name: "one of each family fails", v4: []string{a, b}, v6: []string{x, y},
			errs:   map[string]error{x: refusedErr(), b: refusedErr()},
			status: check.StatusWarn, code: "tcp.partial",
			summary: "IPv6 reachable on 1 of 2 addresses (0ms), 2001:db8::1 connection refused, IPv4 reachable on 1 of 2 addresses (0ms), 192.0.2.2 connection refused",
		},
		{
			name: "all refuse", v4: []string{a, b}, errs: map[string]error{a: refusedErr(), b: refusedErr()},
			status: check.StatusFail, code: "tcp.refused",
			summary: "IPv4 connection refused on both addresses",
		},
		{
			name: "all fail differently", v4: []string{a, b}, errs: map[string]error{a: refusedErr(), b: context.DeadlineExceeded},
			status: check.StatusFail, code: "tcp.both",
			summary: "IPv4 failed on both addresses",
		},
		{
			name: "only ipv4", v4: []string{a}, v6: []string{x}, errs: map[string]error{x: refusedErr()}, only: FamilyV4,
			status: check.StatusPass, code: "tcp.ok", summary: "IPv4 reachable (0ms)",
		},
		{
			name: "only ipv6 and no address", v4: []string{a}, only: FamilyV6,
			status: check.StatusFail, code: "tcp.no_address", summary: "no IPv6 address to dial",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &fakeDialer{spec: map[string]dialBehavior{}}
			for _, ip := range tt.v4 {
				arm(d, FamilyV4, ip, "443", tt.errs[ip])
			}
			for _, ip := range tt.v6 {
				arm(d, FamilyV6, ip, "443", tt.errs[ip])
			}
			c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, tt.v4, tt.v6), d)
			c.SetFamily(tt.only)
			got := c.Run(context.Background())
			t.Cleanup(func() { _ = c.Close() })
			if got.Status != tt.status || got.Code != tt.code || got.Summary != tt.summary {
				t.Fatalf("got  %s %s %q\nwant %s %s %q", got.Status, got.Code, got.Summary, tt.status, tt.code, tt.summary)
			}
			if (got.Err == nil) != (tt.status == check.StatusPass) {
				t.Fatalf("err %v", got.Err)
			}
		})
	}
}

func TestAddressCap(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{spec: map[string]dialBehavior{}}
	var ips []string
	for i := range MaxPerFamily + 3 {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		ips = append(ips, ip)
		arm(d, FamilyV4, ip, "443", nil)
	}
	c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, ips, nil), d)
	got := c.Run(context.Background())
	t.Cleanup(func() { _ = c.Close() })
	if len(d.Calls()) != MaxPerFamily || detOf(t, got).Omitted != 3 {
		t.Fatalf("dialed %d, omitted %d", len(d.Calls()), detOf(t, got).Omitted)
	}
	if want := "IPv4 reachable on all 8 addresses (0ms), 3 more not dialed"; got.Summary != want {
		t.Fatalf("summary %q", got.Summary)
	}
}

func TestLoserOwnership(t *testing.T) {
	t.Parallel()
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%v", keep), func(t *testing.T) {
			t.Parallel()
			d := &fakeDialer{spec: map[string]dialBehavior{}}
			first := arm(d, FamilyV4, "192.0.2.1", "443", nil)
			second := arm(d, FamilyV4, "192.0.2.2", "443", nil)
			c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, []string{"192.0.2.1", "192.0.2.2"}, nil), d)
			if keep {
				c.KeepLosers()
			}
			c.Run(context.Background())
			if first.closed.Load() || second.closed.Load() == keep {
				t.Fatalf("winner closed %v, loser closed %v", first.closed.Load(), second.closed.Load())
			}
			if keep {
				conns, winner := c.TakeAll()
				if len(conns) != 2 || winner != 0 || conns[1].Address != "192.0.2.2:443" {
					t.Fatalf("%+v winner %d", conns, winner)
				}
				if c.Conn() != nil {
					t.Fatal("Conn after TakeAll")
				}
				for _, ac := range conns {
					_ = ac.Conn.Close()
				}
				return
			}
			_ = c.Close()
			if !first.closed.Load() {
				t.Fatal("Close left the winner open")
			}
		})
	}
}

func TestGraceCoversEveryAddress(t *testing.T) {
	t.Parallel()
	up := &fakeConn{}
	d := &fakeDialer{spec: map[string]dialBehavior{
		"192.0.2.1:443": {block: true},
		"192.0.2.2:443": {conn: up},
		"192.0.2.3:443": {block: true},
	}}
	c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}, nil), d)
	c.afterFn = func(time.Duration) <-chan time.Time {
		ch := make(chan time.Time, 1)
		ch <- time.Time{}
		return ch
	}
	got := c.Run(context.Background())
	det := detOf(t, got)
	if got.Code != "tcp.partial" || det.WinnerAddress != "192.0.2.2:443" || det.Grace != graceFloor {
		t.Fatalf("%s %+v", got.Code, det)
	}
	for _, i := range []int{0, 2} {
		if det.Attempts[i].Outcome != OutcomeNoResponse {
			t.Fatalf("attempt %d %+v", i, det.Attempts[i])
		}
	}
	var conn net.Conn = up
	if c.Conn() != conn {
		t.Fatal("winner was not transferred")
	}
}
