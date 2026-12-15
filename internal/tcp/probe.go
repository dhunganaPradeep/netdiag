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

type dialJob struct {
	ch     chan dialResult
	cancel context.CancelFunc
}

func (c *Check) execute(ctx context.Context, specs []dialSpec) (string, map[string]dialResult, time.Duration) {
	out := make(map[string]dialResult, len(specs))
	switch len(specs) {
	case 0:
		return "", out, 0
	case 1:
		res := c.dial(ctx, specs[0])
		winner := ""
		if res.outcome == OutcomeConnected {
			winner = specs[0].family
		}
		res = discardLoser(res, specs[0].family, winner)
		out[specs[0].family] = res
		return winner, out, 0
	default:
		winner, a, b, grace := c.raceTwo(ctx, specs[0], specs[1])
		out[specs[0].family] = a
		out[specs[1].family] = b
		return winner, out, grace
	}
}

func (c *Check) raceTwo(ctx context.Context, specA, specB dialSpec) (winner string, resA, resB dialResult, grace time.Duration) {
	jobA := c.start(ctx, specA)
	jobB := c.start(ctx, specB)
	defer jobA.cancel()
	defer jobB.cancel()

	var haveA, haveB bool
	select {
	case resA = <-jobA.ch:
		haveA = true
	case resB = <-jobB.ch:
		haveB = true
	case <-ctx.Done():
		resA = abandon(&jobA, OutcomeTimeout, 0)
		resB = abandon(&jobB, OutcomeTimeout, 0)
		haveA, haveB = true, true
	}

	if !haveA || !haveB {
		var pending *dialJob
		var have *dialResult
		var slot *dialResult
		if haveA {
			have = &resA
			pending = &jobB
			slot = &resB
		} else {
			have = &resB
			pending = &jobA
			slot = &resA
		}
		res := c.finishPending(ctx, pending, have)
		if res.outcome == OutcomeNoResponse {
			grace = res.dur
		}
		*slot = res
	}

	winner = pickWinner(specA.family, resA, specB.family, resB)
	resA = discardLoser(resA, specA.family, winner)
	resB = discardLoser(resB, specB.family, winner)
	return winner, resA, resB, grace
}

func (c *Check) finishPending(ctx context.Context, pending *dialJob, have *dialResult) dialResult {
	if have.outcome != OutcomeConnected {
		return c.waitOne(ctx, pending, 0, false)
	}
	if got, ok := tryRecv(pending.ch); ok {
		return got
	}
	g, early := c.graceBudget(ctx, have.dur)
	if early {
		return c.waitOne(ctx, pending, g, true)
	}
	return c.waitOne(ctx, pending, 0, false)
}

func (c *Check) start(ctx context.Context, spec dialSpec) dialJob {
	ch := make(chan dialResult, 1)
	jctx, cancel := context.WithCancel(ctx)
	go func() {
		ch <- c.dial(jctx, spec)
	}()
	return dialJob{ch: ch, cancel: cancel}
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

func (c *Check) waitOne(ctx context.Context, job *dialJob, grace time.Duration, early bool) dialResult {
	select {
	case res := <-job.ch:
		return res
	default:
	}
	if !early {
		if rem, ok := c.remaining(ctx); ok && rem <= 0 {
			return abandon(job, OutcomeTimeout, 0)
		}
		if err := ctx.Err(); err != nil {
			return abandon(job, OutcomeTimeout, 0)
		}
		select {
		case res := <-job.ch:
			return res
		case <-ctx.Done():
			return abandon(job, OutcomeTimeout, 0)
		}
	}
	ch, stop := c.graceChan(grace)
	defer stop()
	select {
	case res := <-job.ch:
		return res
	case <-ch:
		return abandon(job, OutcomeNoResponse, grace)
	case <-ctx.Done():
		return abandon(job, OutcomeTimeout, 0)
	}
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

func tryRecv(ch <-chan dialResult) (dialResult, bool) {
	select {
	case res := <-ch:
		return res, true
	default:
		return dialResult{}, false
	}
}

func abandon(job *dialJob, outcome string, grace time.Duration) dialResult {
	job.cancel()
	res := <-job.ch
	if res.outcome == OutcomeConnected && res.conn != nil && res.err == nil {
		return res
	}
	if res.err != nil && !isContextErr(res.err) {
		if res.conn != nil {
			_ = res.conn.Close()
			res.conn = nil
		}
		return res
	}
	if res.conn != nil {
		_ = res.conn.Close()
		res.conn = nil
	}
	if outcome == OutcomeNoResponse {
		res.outcome = OutcomeNoResponse
		res.dur = grace
		res.conn = nil
		res.err = fmt.Errorf("no response within %dms (not waited full timeout)", grace.Milliseconds())
		return res
	}
	res.outcome = OutcomeTimeout
	res.conn = nil
	if res.err == nil {
		res.err = context.DeadlineExceeded
	}
	return res
}

func pickWinner(famA string, a dialResult, famB string, b dialResult) string {
	aOK := a.outcome == OutcomeConnected
	bOK := b.outcome == OutcomeConnected
	switch {
	case aOK && bOK:
		if !a.at.Before(b.at) && !b.at.Before(a.at) {
			if famB == FamilyV6 && famA != FamilyV6 {
				return famB
			}
			return famA
		}
		if a.at.Before(b.at) {
			return famA
		}
		return famB
	case aOK:
		return famA
	case bOK:
		return famB
	default:
		return ""
	}
}

func discardLoser(res dialResult, family, winner string) dialResult {
	if res.conn == nil {
		return res
	}
	if family == winner && res.outcome == OutcomeConnected {
		return res
	}
	_ = res.conn.Close()
	res.conn = nil
	return res
}
