package tlsdiag

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
)

const (
	// CodePartial is the TLS code when some addresses did worse than the best one.
	CodePartial = "tls.partial"

	// peerWaitFloor leaves time to resend a lost packet.
	peerWaitFloor = 2 * time.Second
)

// AddressResult is one address's handshake.
type AddressResult struct {
	// Address is the host:port that was dialed.
	Address string `json:"address"`
	// Status is PASS, WARN, or FAIL.
	Status check.Status `json:"status"`
	// Class is the stable classification id.
	Class string `json:"class"`
	// FingerprintSHA256 is the leaf fingerprint, or empty without a certificate.
	FingerprintSHA256 string `json:"fingerprint_sha256,omitempty"`
	// NotAfter is the leaf's expiry, RFC 3339, or empty without a certificate.
	NotAfter string `json:"not_after,omitempty"`
	// Duration is how long the handshake ran.
	Duration time.Duration `json:"-"`
	// Error is the handshake or verification error, when there is one.
	Error string `json:"error,omitempty"`
}

type peer struct {
	i       int
	address string
	res     check.Result
	conn    *tls.Conn
	took    time.Duration
}

// handshakeAll handshakes every connection at the same time and returns the
// best result and its connection. The rest are closed. winner is TCP's choice.
func (c *Check) handshakeAll(ctx context.Context, conns []tcp.AddrConn, winner int) (check.Result, *tls.Conn, time.Duration) {
	peers := c.collect(ctx, conns)
	if errors.Is(ctx.Err(), context.Canceled) {
		peers, winner = finished(peers, winner)
	}
	best := pickBest(peers, winner)
	for i := range peers {
		if i != best && peers[i].conn != nil {
			_ = peers[i].conn.Close()
		}
	}
	return merge(peers, best), peers[best].conn, peers[best].took
}

// collect returns one peer per connection, in the same order. The wait for the
// others is bounded once one handshake has produced a usable connection.
func (c *Check) collect(ctx context.Context, conns []tcp.AddrConn) []peer {
	jctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan peer, len(conns))
	for i, ac := range conns {
		go func() {
			start := c.now()
			res, conn := c.handshake(jctx, ac.Conn)
			done <- peer{i: i, address: ac.Address, res: res, conn: conn, took: c.since(start)}
		}()
	}
	peers := make([]peer, len(conns))
	var limit <-chan time.Time
	var window time.Duration
	cut := false
	for n := 0; n < len(conns); {
		select {
		case p := <-done:
			n++
			if cut && ctx.Err() == nil && errors.Is(p.res.Err, context.Canceled) {
				p.res.Err = fmt.Errorf("handshake not finished within %dms (not waited full timeout)", window.Milliseconds())
			}
			peers[p.i] = p
			if limit == nil && !cut && p.res.Status != check.StatusFail && n < len(conns) {
				window = peerWait(p.took)
				timer := time.NewTimer(window)
				defer timer.Stop()
				limit = timer.C
			}
		case <-limit:
			cut = true
			limit = nil
			cancel()
		}
	}
	return peers
}

func peerWait(took time.Duration) time.Duration {
	return max(peerWaitFloor, 3*took)
}

// finished drops handshakes that ended only because the run was interrupted,
// so Ctrl-C is not reported as a bad address. It keeps at least one peer.
func finished(peers []peer, winner int) ([]peer, int) {
	var out []peer
	at := 0
	for i, p := range peers {
		if errors.Is(p.res.Err, context.Canceled) {
			if p.conn != nil {
				_ = p.conn.Close()
			}
			continue
		}
		if i == winner {
			at = len(out)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return peers[winner : winner+1], 0
	}
	return out, at
}

func rank(status check.Status) int {
	switch status {
	case check.StatusPass:
		return 0
	case check.StatusWarn:
		return 1
	default:
		return 2
	}
}

// pickBest prefers PASS, then WARN. TCP's winner is kept on a tie. When every
// address failed, the first in address order is used so the report is stable.
func pickBest(peers []peer, winner int) int {
	best := 0
	for i := range peers {
		if rank(peers[i].res.Status) < rank(peers[best].res.Status) {
			best = i
		}
	}
	if status := peers[winner].res.Status; status != check.StatusFail && status == peers[best].res.Status {
		return winner
	}
	return best
}

func merge(peers []peer, best int) check.Result {
	res := peers[best].res
	det, ok := res.Details.(Details)
	if !ok {
		return res
	}
	det.Address = peers[best].address
	if len(peers) == 1 {
		res.Details = det
		return res
	}
	var worse []peer
	for _, p := range peers {
		det.Addresses = append(det.Addresses, p.result())
		if rank(p.res.Status) > rank(res.Status) {
			worse = append(worse, p)
		}
	}
	res.Details = det
	if len(worse) == 0 {
		return res
	}
	first := worse[0]
	summary := fmt.Sprintf("%d of %d addresses did worse: %s %s", len(worse), len(peers), hostOf(first.address), first.res.Summary)
	if more := len(worse) - 1; more > 0 {
		summary += fmt.Sprintf(" and %d more", more)
	}
	res.Status = check.StatusWarn
	res.Code = CodePartial
	res.Summary = summary
	res.Err = errors.New(summary)
	if first.res.Err != nil {
		res.Err = fmt.Errorf("%s: %w", hostOf(first.address), first.res.Err)
	}
	return res
}

func (p peer) result() AddressResult {
	out := AddressResult{Address: p.address, Status: p.res.Status, Duration: p.took}
	if det, ok := p.res.Details.(Details); ok {
		out.Class = det.Class
		if len(det.Certificates) > 0 {
			out.FingerprintSHA256 = det.Certificates[0].FingerprintSHA256
			out.NotAfter = det.Certificates[0].NotAfter
		}
	}
	if p.res.Err != nil {
		out.Error = p.res.Err.Error()
	}
	return out
}

func hostOf(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	return host
}
