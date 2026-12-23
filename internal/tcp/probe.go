package tcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

type dialSpec struct {
	family  string
	network string
	address string
}

type dialResult struct {
	outcome string
	dur     time.Duration
	at      time.Time
	err     error
	conn    net.Conn
}

type indexed struct {
	i   int
	res dialResult
}

// execute dials every spec at the same time and returns results in spec order.
// winner is an index, or -1. Once one dial connects, the others share one grace
// window. Every connection that opened is still open when it returns.
func (c *Check) execute(ctx context.Context, specs []dialSpec) (winner int, out []dialResult, grace time.Duration) {
	out = make([]dialResult, len(specs))
	if len(specs) == 0 {
		return -1, out, 0
	}
	jctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan indexed, len(specs))
	for i, spec := range specs {
		go func() { done <- indexed{i: i, res: c.dial(jctx, spec)} }()
	}

	var graceCh <-chan time.Time
	var window time.Duration
	connected := false
	pending := len(specs)
	cut := ""
	for pending > 0 && cut == "" {
		select {
		case d := <-done:
			out[d.i] = d.res
			pending--
			if connected || d.res.outcome != OutcomeConnected || pending == 0 {
				continue
			}
			connected = true
			if rem, ok := c.remaining(ctx); ok && rem <= 0 {
				cut = OutcomeTimeout
				continue
			}
			if g, early := c.graceBudget(ctx, d.res.dur); early {
				window = g
				ch, stop := c.graceChan(g)
				defer stop()
				graceCh = ch
			}
		case <-graceCh:
			cut = OutcomeNoResponse
		case <-ctx.Done():
			cut = OutcomeTimeout
		}
	}
	cancel()
	for ; pending > 0; pending-- {
		d := <-done
		out[d.i] = relabel(d.res, cut, window)
		if out[d.i].outcome == OutcomeNoResponse {
			grace = window
		}
	}
	return pickWinner(specs, out), out, grace
}

func (c *Check) dial(ctx context.Context, spec dialSpec) dialResult {
	start := c.now()
	if err := ctx.Err(); err != nil {
		return dialResult{outcome: OutcomeTimeout, dur: c.since(start), at: c.now(), err: err}
	}
	conn, err := c.dialer.DialContext(ctx, spec.network, spec.address)
	res := dialResult{dur: c.since(start), at: c.now(), err: err}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		res.outcome = classifyAttempt(err)
		return res
	}
	if conn == nil {
		res.outcome = OutcomeOther
		res.err = errors.New("dial returned no connection")
		return res
	}
	res.conn = conn
	res.outcome = OutcomeConnected
	return res
}

func (c *Check) graceChan(d time.Duration) (<-chan time.Time, func()) {
	if c.afterFn != nil {
		return c.afterFn(d), func() {}
	}
	timer := time.NewTimer(d)
	return timer.C, func() { timer.Stop() }
}

func (c *Check) graceBudget(ctx context.Context, connect time.Duration) (time.Duration, bool) {
	g := graceFor(connect)
	rem, ok := c.remaining(ctx)
	if !ok {
		return g, true
	}
	if rem <= g {
		return rem, false
	}
	return g, true
}

func (c *Check) remaining(ctx context.Context) (time.Duration, bool) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, false
	}
	if c.untilFn != nil {
		return c.untilFn(deadline), true
	}
	return time.Until(deadline), true
}

func graceFor(connect time.Duration) time.Duration {
	if connect < 0 {
		connect = 0
	}
	if connect >= graceCeil {
		return graceCeil
	}
	g := connect * 3
	if g < graceFloor {
		return graceFloor
	}
	if g > graceCeil {
		return graceCeil
	}
	return g
}

// relabel names a dial that was cancelled because the wait ended.
// A connect or a real error that finished first is kept as it is.
func relabel(res dialResult, outcome string, window time.Duration) dialResult {
	if res.err == nil || !isContextErr(res.err) {
		return res
	}
	if outcome == OutcomeNoResponse {
		res.outcome = OutcomeNoResponse
		res.dur = window
		res.err = fmt.Errorf("no response within %dms (not waited full timeout)", window.Milliseconds())
		return res
	}
	res.outcome = OutcomeTimeout
	return res
}

// pickWinner returns the first connect. IPv6 wins an exact tie, then address order.
func pickWinner(specs []dialSpec, results []dialResult) int {
	best := -1
	for i, res := range results {
		if res.outcome != OutcomeConnected {
			continue
		}
		switch {
		case best < 0 || res.at.Before(results[best].at):
			best = i
		case res.at.Equal(results[best].at) && specs[i].family == FamilyV6 && specs[best].family != FamilyV6:
			best = i
		}
	}
	return best
}
