package tcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/target"
)

func TestDialOutcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		raw       string
		dnsStatus check.Status
		v4        []string
		v6        []string
		v4err     error
		v6err     error
		status    check.Status
		summary   string
		winner    string
	}{
		{
			name: "success", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, status: check.StatusPass,
			summary: "IPv4 reachable (0ms)", winner: FamilyV4,
		},
		{
			name: "success v6", raw: "https://example.com/v1",
			v6: []string{"2001:db8::10"}, status: check.StatusPass,
			summary: "IPv6 reachable (0ms)", winner: FamilyV6,
		},
		{
			name: "refused", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v4err: refusedErr(), status: check.StatusFail,
			summary: "IPv4 connection refused",
		},
		{
			name: "timeout", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v4err: context.DeadlineExceeded, status: check.StatusFail,
			summary: "IPv4 timed out",
		},
		{
			name: "network unreachable", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v4err: netUnreachErr(), status: check.StatusFail,
			summary: "IPv4 network unreachable",
		},
		{
			name: "host unreachable", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v4err: hostUnreachErr(), status: check.StatusFail,
			summary: "IPv4 host unreachable",
		},
		{
			name: "other", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v4err: errors.New("boom"), status: check.StatusFail,
			summary: "IPv4 dial failed",
		},
		{
			name: "dual stack", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v6: []string{"2001:db8::10"},
			status: check.StatusPass, winner: FamilyV6,
			summary: "IPv6 reachable (0ms), IPv4 reachable (0ms)",
		},
		{
			name: "v6 timeout v4 ok", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v6: []string{"2001:db8::10"},
			v6err: context.DeadlineExceeded, status: check.StatusWarn, winner: FamilyV4,
			summary: "IPv6 timed out, IPv4 reachable (0ms)",
		},
		{
			name: "v6 ok v4 refused", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v6: []string{"2001:db8::10"},
			v4err: refusedErr(), status: check.StatusWarn, winner: FamilyV6,
			summary: "IPv4 connection refused, IPv6 reachable (0ms)",
		},
		{
			name: "both fail", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v6: []string{"2001:db8::10"},
			v6err: refusedErr(), v4err: context.DeadlineExceeded, status: check.StatusFail,
			summary: "IPv6 connection refused, IPv4 timed out",
		},
		{
			name: "both timeout", raw: "https://example.com/v1",
			v4: []string{"192.0.2.10"}, v6: []string{"2001:db8::10"},
			v4err: context.DeadlineExceeded, v6err: context.DeadlineExceeded,
			status: check.StatusFail, summary: "IPv4 and IPv6 timed out",
		},
		{
			name: "dns warn still dials", raw: "https://example.com/v1",
			dnsStatus: check.StatusWarn, v4: []string{"192.0.2.10"},
			status: check.StatusPass, summary: "IPv4 reachable (0ms)", winner: FamilyV4,
		},
		{
			name: "http port", raw: "http://example.com/a",
			v4: []string{"192.0.2.10"}, status: check.StatusPass,
			summary: "IPv4 reachable (0ms)", winner: FamilyV4,
		},
		{
			name: "explicit port", raw: "https://example.com:8443/v1",
			v4: []string{"192.0.2.10"}, status: check.StatusPass,
			summary: "IPv4 reachable (0ms)", winner: FamilyV4,
		},
		{
			name: "first address only", raw: "https://example.com/v1",
			v4: []string{"192.0.2.1", "192.0.2.2"}, v6: []string{"2001:db8::1", "2001:db8::2"},
			status: check.StatusPass, winner: FamilyV6,
			summary: "IPv6 reachable (0ms), IPv4 reachable (0ms)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tgt := mustParse(t, tt.raw)
			st := tt.dnsStatus
			if st == "" {
				st = check.StatusPass
			}
			d := &fakeDialer{spec: map[string]dialBehavior{}}
			conns := map[string]*fakeConn{}
			if len(tt.v4) > 0 {
				conns[FamilyV4] = arm(d, FamilyV4, tt.v4[0], tgt.Port, tt.v4err)
			}
			if len(tt.v6) > 0 {
				conns[FamilyV6] = arm(d, FamilyV6, tt.v6[0], tgt.Port, tt.v6err)
			}
			c := newFrozen(tgt, dnsResult(st, tt.v4, tt.v6), d)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got := c.Run(ctx)
			t.Cleanup(func() { _ = c.Close() })
			if got.Status != tt.status || got.Summary != tt.summary {
				t.Fatalf("status %s %q, want %s %q", got.Status, got.Summary, tt.status, tt.summary)
			}
			if got.Duration != 0 {
				t.Fatalf("duration %s, want frozen clock", got.Duration)
			}
			if tt.status == check.StatusPass && got.Err != nil {
				t.Fatalf("err %v", got.Err)
			}
			if tt.status != check.StatusPass && got.Err == nil {
				t.Fatal("expected phase error")
			}
			if tt.name == "timeout" && !errors.Is(got.Err, context.DeadlineExceeded) {
				t.Fatalf("err %v", got.Err)
			}
			det := detOf(t, got)
			if det.Port != tgt.Port || det.Winner != tt.winner {
				t.Fatalf("details port %s winner %s", det.Port, det.Winner)
			}
			if len(tt.v6) > 0 && len(tt.v4) > 0 {
				if len(det.Attempts) != 2 || det.Attempts[0].Family != FamilyV6 || det.Attempts[1].Family != FamilyV4 {
					t.Fatalf("attempts %+v", det.Attempts)
				}
			}
			want := map[string]string{}
			if len(tt.v4) > 0 {
				network, address := dialKey(FamilyV4, tt.v4[0], tgt.Port)
				want[address] = network
			}
			if len(tt.v6) > 0 {
				network, address := dialKey(FamilyV6, tt.v6[0], tgt.Port)
				want[address] = network
			}
			calls := d.Calls()
			if len(calls) != len(want) {
				t.Fatalf("dials %+v, want %v", calls, want)
			}
			for _, call := range calls {
				if want[call.address] != call.network {
					t.Fatalf("call %+v, want %v", call, want)
				}
			}
			conn := c.Conn()
			if tt.winner == "" {
				if conn != nil {
					t.Fatal("unexpected connection")
				}
			} else if conn != conns[tt.winner] {
				t.Fatal("Conn did not transfer the winner")
			}
			if c.Conn() != nil {
				t.Fatal("second Conn")
			}
			for family, fc := range conns {
				if fc == nil {
					continue
				}
				if family == tt.winner && fc.closed.Load() {
					t.Fatal("winner closed")
				}
				if family != tt.winner && !fc.closed.Load() {
					t.Fatalf("%s loser still open", family)
				}
			}
			if conn != nil {
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if tt.name == "dual stack" {
				body, err := json.Marshal(det)
				if err != nil {
					t.Fatal(err)
				}
				var back Details
				if err := json.Unmarshal(body, &back); err != nil {
					t.Fatal(err)
				}
				if back.Winner != FamilyV6 || len(back.Attempts) != 2 || back.Attempts[0].Outcome != OutcomeConnected {
					t.Fatalf("json %+v", back)
				}
			}
		})
	}
}

func TestGraceWindowExpiry(t *testing.T) {
	t.Parallel()
	tgt := mustParse(t, "https://example.com/v1")
	v4 := &fakeConn{}
	v6addr := net.JoinHostPort(net.ParseIP("2001:db8::10").String(), "443")
	v4addr := net.JoinHostPort("192.0.2.10", "443")
	d := &fakeDialer{spec: map[string]dialBehavior{
		v6addr: {block: true},
		v4addr: {conn: v4},
	}}
	var waits []time.Duration
	c := newFrozen(tgt, dnsResult(check.StatusPass, []string{"192.0.2.10"}, []string{"2001:db8::10"}), d)
	c.afterFn = func(wait time.Duration) <-chan time.Time {
		waits = append(waits, wait)
		ch := make(chan time.Time, 1)
		ch <- time.Time{}
		return ch
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := c.Run(ctx)
	t.Cleanup(func() { _ = c.Close() })
	want := "IPv6 no response within 250ms (not waited full timeout), IPv4 reachable (0ms)"
	if got.Status != check.StatusWarn || got.Summary != want {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if errors.Is(got.Err, context.Canceled) || errors.Is(got.Err, context.DeadlineExceeded) {
		t.Fatalf("grace surfaced the cancel: %v", got.Err)
	}
	det := detOf(t, got)
	if det.Winner != FamilyV4 || det.Grace != 250*time.Millisecond {
		t.Fatalf("details %+v", det)
	}
	if len(det.Attempts) != 2 || det.Attempts[0].Outcome != OutcomeNoResponse || det.Attempts[0].Duration != 250*time.Millisecond {
		t.Fatalf("attempts %+v", det.Attempts)
	}
	if len(waits) != 1 || waits[0] != graceFloor {
		t.Fatalf("grace waits %v", waits)
	}
	if v4.closed.Load() {
		t.Fatal("winner closed")
	}
	if conn := c.Conn(); conn != v4 {
		t.Fatal("winner was not transferred")
	}
}

func TestGraceStopsAtDeadline(t *testing.T) {
	t.Parallel()
	tgt := mustParse(t, "https://example.com/v1")
	v4 := &fakeConn{}
	v6addr := net.JoinHostPort(net.ParseIP("2001:db8::10").String(), "443")
	v4addr := net.JoinHostPort("192.0.2.10", "443")
	d := &fakeDialer{spec: map[string]dialBehavior{
		v6addr: {block: true},
		v4addr: {conn: v4},
	}}
	c := newFrozen(tgt, dnsResult(check.StatusPass, []string{"192.0.2.10"}, []string{"2001:db8::10"}), d)
	c.untilFn = func(time.Time) time.Duration { return 0 }
	c.afterFn = func(time.Duration) <-chan time.Time {
		t.Error("grace timer ran inside the deadline")
		ch := make(chan time.Time, 1)
		ch <- time.Time{}
		return ch
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	got := c.Run(ctx)
	t.Cleanup(func() { _ = c.Close() })
	if got.Status != check.StatusWarn || got.Summary != "IPv6 timed out, IPv4 reachable (0ms)" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	det := detOf(t, got)
	if det.Grace != 0 || det.Attempts[0].Outcome != OutcomeTimeout {
		t.Fatalf("details %+v", det)
	}
}

func TestDNSFailSkips(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{spec: map[string]dialBehavior{}}
	c := newFrozen(mustParse(t, "https://example.com"), check.Result{
		Name: "dns", Status: check.StatusFail, Summary: "NXDOMAIN: name does not exist",
	}, d)
	got := c.Run(context.Background())
	if got.Status != check.StatusSkip || got.Summary != "skipped: dns failed" || got.Err != nil {
		t.Fatalf("%s %s %v", got.Status, got.Summary, got.Err)
	}
	det := detOf(t, got)
	if det.Reason != ReasonDNSFailed || len(det.Attempts) != 0 || len(d.Calls()) != 0 {
		t.Fatalf("details %+v calls %d", det, len(d.Calls()))
	}
}

func TestDNSSkipOtherDoesNotDial(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{spec: map[string]dialBehavior{}}
	c := newFrozen(mustParse(t, "https://example.com"), check.Result{
		Name: "dns", Status: check.StatusSkip, Summary: "skipped: something",
		Details: dns.Details{Reason: "resolver not configured", CNAMEChain: []string{}, Queries: []dns.Query{}},
	}, d)
	got := c.Run(context.Background())
	if got.Status != check.StatusSkip || got.Summary != "skipped: resolver not configured" || len(d.Calls()) != 0 {
		t.Fatalf("%s %s calls %d", got.Status, got.Summary, len(d.Calls()))
	}
}

func TestIPLiteral(t *testing.T) {
	t.Parallel()
	tests := []struct {
		raw     string
		network string
		address string
		winner  string
	}{
		{raw: "http://192.0.2.10:8080/a", network: "tcp4", address: "192.0.2.10:8080", winner: FamilyV4},
		{raw: "https://[2001:db8::7]/", network: "tcp6", address: "[2001:db8::7]:443", winner: FamilyV6},
		{raw: "https://[fe80::1%25eth0]/", network: "tcp6", address: "[fe80::1%eth0]:443", winner: FamilyV6},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			t.Parallel()
			fc := &fakeConn{}
			d := &fakeDialer{spec: map[string]dialBehavior{tt.address: {conn: fc}}}
			c := newFrozen(mustParse(t, tt.raw), check.Result{
				Name: "dns", Status: check.StatusSkip, Summary: "skipped: target is an IP literal",
				Details: dns.Details{Reason: dns.ReasonIPLiteral, CNAMEChain: []string{}, Queries: []dns.Query{}},
			}, d)
			got := c.Run(context.Background())
			t.Cleanup(func() { _ = c.Close() })
			wantSummary := "IPv6 reachable (0ms)"
			if tt.winner == FamilyV4 {
				wantSummary = "IPv4 reachable (0ms)"
			}
			if got.Status != check.StatusPass || got.Summary != wantSummary {
				t.Fatalf("%s %s", got.Status, got.Summary)
			}
			calls := d.Calls()
			if len(calls) != 1 || calls[0].network != tt.network || calls[0].address != tt.address {
				t.Fatalf("calls %+v", calls)
			}
			det := detOf(t, got)
			if det.Winner != tt.winner || len(det.Attempts) != 1 || det.Attempts[0].Outcome != OutcomeConnected {
				t.Fatalf("details %+v", det)
			}
		})
	}
}

func TestCanceledBeforeDial(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{spec: map[string]dialBehavior{}}
	c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, []string{"192.0.2.10"}, []string{"2001:db8::10"}), d)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := c.Run(ctx)
	if got.Status != check.StatusFail || got.Summary != "IPv4 and IPv6 timed out" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if !errors.Is(got.Err, context.Canceled) || len(d.Calls()) != 0 {
		t.Fatalf("err %v calls %d", got.Err, len(d.Calls()))
	}
}

func TestDialHonorsContext(t *testing.T) {
	t.Parallel()
	addr := "192.0.2.10:443"
	entered := make(chan struct{})
	d := &fakeDialer{spec: map[string]dialBehavior{
		addr: {block: true, entered: entered},
	}}
	c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, []string{"192.0.2.10"}, nil), d)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		select {
		case <-entered:
			cancel()
		case <-ctx.Done():
		}
	}()
	got := c.Run(ctx)
	if got.Status != check.StatusFail || got.Summary != "IPv4 timed out" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if !errors.Is(got.Err, context.Canceled) {
		t.Fatalf("err %v", got.Err)
	}
	calls := d.Calls()
	if len(calls) != 1 || calls[0].network != "tcp4" || calls[0].address != addr {
		t.Fatalf("calls %+v", calls)
	}
}

func TestDialsOverlap(t *testing.T) {
	t.Parallel()
	inner := &fakeDialer{spec: map[string]dialBehavior{
		"192.0.2.10:443":     {conn: &fakeConn{}},
		"[2001:db8::10]:443": {conn: &fakeConn{}},
	}}
	g := &gateDialer{release: make(chan struct{}), inner: inner}
	c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, []string{"192.0.2.10"}, []string{"2001:db8::10"}), g)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := c.Run(ctx)
	t.Cleanup(func() { _ = c.Close() })
	if got.Status != check.StatusPass || got.Summary != "IPv6 reachable (0ms), IPv4 reachable (0ms)" {
		t.Fatalf("%s %q (families did not overlap)", got.Status, got.Summary)
	}
}

func TestNoAddress(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{spec: map[string]dialBehavior{}}
	c := newFrozen(mustParse(t, "https://example.com"), dnsResult(check.StatusPass, nil, nil), d)
	got := c.Run(context.Background())
	if got.Status != check.StatusFail || got.Summary != "no address to dial" || len(d.Calls()) != 0 {
		t.Fatalf("%s %s calls %d", got.Status, got.Summary, len(d.Calls()))
	}
}

func TestInvalidAddress(t *testing.T) {
	t.Parallel()
	v4 := &fakeConn{}
	d := &fakeDialer{spec: map[string]dialBehavior{"192.0.2.10:443": {conn: v4}}}
	res := dnsResult(check.StatusPass, []string{"192.0.2.10"}, []string{"not-an-ip"})
	c := newFrozen(mustParse(t, "https://example.com"), res, d)
	got := c.Run(context.Background())
	t.Cleanup(func() { _ = c.Close() })
	if got.Status != check.StatusWarn || got.Summary != "IPv6 dial failed, IPv4 reachable (0ms)" {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	if len(d.Calls()) != 1 {
		t.Fatalf("calls %+v", d.Calls())
	}
}

func TestMissingDNS(t *testing.T) {
	t.Parallel()
	d := &fakeDialer{spec: map[string]dialBehavior{}}
	got := newFrozen(mustParse(t, "https://example.com"), check.Result{}, d).Run(context.Background())
	if got.Status != check.StatusFail || got.Summary != "missing dns result" || len(d.Calls()) != 0 {
		t.Fatalf("%s %s", got.Status, got.Summary)
	}
	got = newFrozen(mustParse(t, "https://example.com"), check.Result{
		Status: check.StatusPass, Details: "nope",
	}, d).Run(context.Background())
	if got.Status != check.StatusFail || got.Summary != "dns details missing" {
		t.Fatalf("%s %s", got.Status, got.Summary)
	}
}

func TestPickWinner(t *testing.T) {
	t.Parallel()
	t0 := time.Unix(0, 0)
	v6 := dialResult{outcome: OutcomeConnected, at: t0.Add(40 * time.Millisecond)}
	v4 := dialResult{outcome: OutcomeConnected, at: t0.Add(10 * time.Millisecond)}
	if got := pickWinner(FamilyV6, v6, FamilyV4, v4); got != FamilyV4 {
		t.Fatalf("faster v4: %s", got)
	}
	v6.at = t0
	v4.at = t0
	if got := pickWinner(FamilyV4, v4, FamilyV6, v6); got != FamilyV6 {
		t.Fatalf("tie prefers v6: %s", got)
	}
	if got := pickWinner(FamilyV6, v6, FamilyV4, dialResult{outcome: OutcomeRefused}); got != FamilyV6 {
		t.Fatalf("only v6: %s", got)
	}
	if got := pickWinner(FamilyV6, dialResult{outcome: OutcomeTimeout}, FamilyV4, dialResult{outcome: OutcomeRefused}); got != "" {
		t.Fatalf("neither: %s", got)
	}
}

func TestGraceFor(t *testing.T) {
	t.Parallel()
	if graceFloor != 250*time.Millisecond || graceCeil != time.Second {
		t.Fatalf("bounds %s %s", graceFloor, graceCeil)
	}
	tests := []struct {
		connect time.Duration
		want    time.Duration
	}{
		{connect: 0, want: 250 * time.Millisecond},
		{connect: 50 * time.Millisecond, want: 250 * time.Millisecond},
		{connect: 100 * time.Millisecond, want: 300 * time.Millisecond},
		{connect: 250 * time.Millisecond, want: 750 * time.Millisecond},
		{connect: 400 * time.Millisecond, want: time.Second},
		{connect: 5 * time.Second, want: time.Second},
		{connect: -time.Millisecond, want: 250 * time.Millisecond},
	}
	for _, tt := range tests {
		if got := graceFor(tt.connect); got != tt.want {
			t.Fatalf("graceFor(%s) = %s, want %s", tt.connect, got, tt.want)
		}
	}
}

func TestAssembleBrokenIPv6(t *testing.T) {
	t.Parallel()
	attempts := []Attempt{
		{Family: FamilyV6, Address: "[2001:db8::10]:443", Outcome: OutcomeTimeout, Duration: 5000 * time.Millisecond, Error: "i/o timeout"},
		{Family: FamilyV4, Address: "192.0.2.10:443", Outcome: OutcomeConnected, Duration: 31 * time.Millisecond},
	}
	got := assemble("443", attempts, []error{errors.New("i/o timeout"), nil}, FamilyV4, 0, nil)
	if got.Summary != "IPv6 timed out, IPv4 reachable (31ms)" || got.Status != check.StatusWarn {
		t.Fatalf("%s %q", got.Status, got.Summary)
	}
	both := []Attempt{
		{Family: FamilyV6, Address: "[2001:db8::10]:443", Outcome: OutcomeConnected, Duration: 40 * time.Millisecond},
		{Family: FamilyV4, Address: "192.0.2.10:443", Outcome: OutcomeConnected, Duration: 10 * time.Millisecond},
	}
	got = assemble("443", both, nil, FamilyV4, 0, nil)
	if got.Status != check.StatusPass || got.Summary != "IPv4 reachable (10ms), IPv6 reachable (40ms)" || got.Err != nil {
		t.Fatalf("%s %q err %v", got.Status, got.Summary, got.Err)
	}
}

func TestClassifyPortable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "nil", err: nil, want: OutcomeConnected},
		{name: "deadline", err: context.DeadlineExceeded, want: OutcomeTimeout},
		{name: "canceled", err: context.Canceled, want: OutcomeTimeout},
		{name: "net timeout", err: timeoutError("i/o timeout"), want: OutcomeTimeout},
		{name: "plain", err: errors.New("boom"), want: OutcomeOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := classifyAttempt(tt.err); got != tt.want {
				t.Fatalf("classify %s, want %s", got, tt.want)
			}
		})
	}
}

type timeoutError string

func (e timeoutError) Error() string   { return string(e) }
func (e timeoutError) Timeout() bool   { return true }
func (e timeoutError) Temporary() bool { return true }

type fakeConn struct {
	closed atomic.Bool
}

func (f *fakeConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (f *fakeConn) Write([]byte) (int, error)        { return 0, net.ErrClosed }
func (f *fakeConn) Close() error                     { f.closed.Store(true); return nil }
func (f *fakeConn) LocalAddr() net.Addr              { return addrString("local") }
func (f *fakeConn) RemoteAddr() net.Addr             { return addrString("remote") }
func (f *fakeConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(time.Time) error { return nil }

type addrString string

func (a addrString) Network() string { return "tcp" }
func (a addrString) String() string  { return string(a) }

type dialBehavior struct {
	err     error
	conn    *fakeConn
	block   bool
	entered chan struct{}
}

type recordedDial struct {
	network string
	address string
}

type fakeDialer struct {
	mu    sync.Mutex
	spec  map[string]dialBehavior
	calls []recordedDial
}

func (d *fakeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	spec, ok := d.spec[address]
	if ok {
		d.calls = append(d.calls, recordedDial{network: network, address: address})
	}
	d.mu.Unlock()
	if !ok {
		return nil, errors.New("unexpected dial " + network + " " + address)
	}
	if spec.entered != nil {
		close(spec.entered)
	}
	if spec.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if spec.err != nil {
		return nil, spec.err
	}
	if spec.conn == nil {
		return nil, errors.New("missing conn")
	}
	return spec.conn, nil
}

func (d *fakeDialer) Calls() []recordedDial {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]recordedDial, len(d.calls))
	copy(out, d.calls)
	return out
}

type gateDialer struct {
	mu      sync.Mutex
	n       int
	release chan struct{}
	inner   Dialer
}

func (g *gateDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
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
	return g.inner.DialContext(ctx, network, address)
}

func arm(d *fakeDialer, family, ip, port string, err error) *fakeConn {
	parsed := net.ParseIP(ip)
	host := parsed.String()
	if family == FamilyV4 {
		host = parsed.To4().String()
	}
	addr := net.JoinHostPort(host, port)
	if err != nil {
		d.spec[addr] = dialBehavior{err: err}
		return nil
	}
	fc := &fakeConn{}
	d.spec[addr] = dialBehavior{conn: fc}
	return fc
}

func newFrozen(tgt target.Target, dnsResult check.Result, d Dialer) *Check {
	c := New(tgt, dnsResult, d)
	c.nowFn = func() time.Time { return time.Unix(0, 0) }
	c.afterFn = func(time.Duration) <-chan time.Time { return make(chan time.Time) }
	return c
}

func dnsResult(status check.Status, v4, v6 []string) check.Result {
	return check.Result{
		Name:   "dns",
		Status: status,
		Details: dns.Details{
			Addresses:  dns.Addresses{V4: addrList(v4), V6: addrList(v6)},
			CNAMEChain: []string{},
			Queries:    []dns.Query{},
		},
	}
}

func addrList(ips []string) []dns.Address {
	if len(ips) == 0 {
		return []dns.Address{}
	}
	out := make([]dns.Address, len(ips))
	for i, ip := range ips {
		out[i] = dns.Address{IP: ip}
	}
	return out
}

func dialKey(family, ip, port string) (string, string) {
	parsed := net.ParseIP(ip)
	host := parsed.String()
	network := "tcp6"
	if family == FamilyV4 {
		network = "tcp4"
		host = parsed.To4().String()
	}
	return network, net.JoinHostPort(host, port)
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
