package tcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/target"
)

const (
	// FamilyV4 is an IPv4 attempt.
	FamilyV4 = "v4"
	// FamilyV6 is an IPv6 attempt.
	FamilyV6 = "v6"

	// OutcomeConnected means the TCP handshake finished.
	OutcomeConnected = "connected"
	// OutcomeTimeout means the dial hit the context deadline or was cancelled.
	OutcomeTimeout = "timeout"
	// OutcomeRefused means the peer reset the handshake.
	OutcomeRefused = "refused"
	// OutcomeNetworkUnreachable means there is no route to the network.
	OutcomeNetworkUnreachable = "network_unreachable"
	// OutcomeHostUnreachable means there is no route to the host.
	OutcomeHostUnreachable = "host_unreachable"
	// OutcomeNoResponse means the dial was still running when the grace window ended.
	OutcomeNoResponse = "no_response"
	// OutcomeOther means the dial failed and none of the classes above match.
	OutcomeOther = "other"

	// ReasonDNSFailed is Details.Reason when DNS failed and TCP did not dial.
	ReasonDNSFailed = "dns failed"

	// MaxPerFamily is how many addresses of one family are dialed, all at once.
	MaxPerFamily = 8

	// graceFloor outlasts one lost SYN, which is sent again after 1s.
	graceFloor = 1500 * time.Millisecond
	graceCeil  = 3 * time.Second
)

// Dialer opens one TCP connection. network is tcp4 or tcp6.
// The address is an IP and port, so the dial must not resolve a name.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Attempt is one address's dial, successful or not.
type Attempt struct {
	// Family is v4 or v6.
	Family string `json:"family"`
	// Address is host:port, the socket that was dialed.
	Address string `json:"address"`
	// Outcome is one of the Outcome constants.
	Outcome string `json:"outcome"`
	// Duration is how long the attempt ran.
	// A grace cutoff uses the grace that was applied, not the full phase timeout.
	Duration time.Duration `json:"-"`
	// Error is the dial error text, when there is one.
	Error string `json:"error,omitempty"`
}

// Details is the TCP Result.Details value.
type Details struct {
	// Port is the port from the URL.
	Port string `json:"port"`
	// Winner is the family whose connection was kept. Empty when nothing connected.
	Winner string `json:"winner,omitempty"`
	// WinnerAddress is the host:port whose connection was kept.
	WinnerAddress string `json:"winner_address,omitempty"`
	// Grace is the grace window that cut off a losing dial. Zero otherwise.
	Grace time.Duration `json:"-"`
	// Attempts are the dials, IPv6 first, in DNS order within a family.
	Attempts []Attempt `json:"attempts"`
	// Omitted is how many addresses were over MaxPerFamily and not dialed.
	Omitted int `json:"addresses_omitted,omitempty"`
	// OnlyFamily is v4 or v6 when --ipv4 or --ipv6 limited the dial.
	OnlyFamily string `json:"only_family,omitempty"`
	// NotTried lists IPv6 addresses that were not dialed because this host
	// has no route to global IPv6. Empty when IPv6 was dialed or DNS returned none.
	NotTried []string `json:"not_tried,omitempty"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason,omitempty"`
}

// Check is the TCP phase. Run dials. Conn transfers the winning connection.
type Check struct {
	target target.Target
	dns    check.Result
	dialer Dialer
	route  RouteProbe
	only   string
	keep   bool

	nowFn   func() time.Time
	afterFn func(time.Duration) <-chan time.Time
	untilFn func(time.Time) time.Duration

	mu     sync.Mutex
	conns  []AddrConn
	winner int
}

// AddrConn is one open connection and the address it reached.
type AddrConn struct {
	// Address is the host:port that was dialed.
	Address string
	// Conn is nil once it has been transferred.
	Conn net.Conn
}

type planned struct {
	spec  dialSpec
	res   dialResult
	ready bool
}

// New returns a TCP check. A nil dialer uses net.Dialer, which does not
// resolve because the address is already an IP. A nil route probe dials
// IPv6. SetRoute installs the per-run probe. The caller bounds ctx
// by --timeout and the time left under --overall-timeout.
func New(tgt target.Target, dnsResult check.Result, d Dialer) *Check {
	if d == nil {
		d = &net.Dialer{}
	}
	return &Check{target: tgt, dns: dnsResult, dialer: d}
}

// Name returns the stable phase id.
func (c *Check) Name() string { return "tcp" }

// SetFamily limits the dial to FamilyV4 or FamilyV6. Empty dials both.
func (c *Check) SetFamily(family string) { c.only = family }

// KeepLosers leaves every connection open for TakeAll. Without it, Run closes
// all of them except the winner.
func (c *Check) KeepLosers() { c.keep = true }

// Run dials every address, up to MaxPerFamily of each family. A failure is a Result, not a Go error.
// The winning connection stays open until Conn or Close.
func (c *Check) Run(ctx context.Context) check.Result {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.dialer == nil {
		c.dialer = &net.Dialer{}
	}
	start := c.now()
	res, conns, winner, won := c.run(ctx)
	res.Duration = c.since(start)
	if winner >= 0 {
		// The phase is the winning dial, not the wait for the other addresses.
		res.Duration = won
		c.store(conns, winner)
	}
	return res
}

// Conn transfers the winning connection. The caller must close it.
// A second call returns nil, and so does a run that did not connect.
func (c *Check) Conn() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.winner < 0 || c.winner >= len(c.conns) {
		return nil
	}
	conn := c.conns[c.winner].Conn
	c.conns[c.winner].Conn = nil
	return conn
}

// TakeAll transfers every open connection, in attempt order. The caller must
// close them. winner is the index of the winning connection, or -1.
func (c *Check) TakeAll() (conns []AddrConn, winner int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	winner = -1
	for i, ac := range c.conns {
		if ac.Conn == nil {
			continue
		}
		if i == c.winner {
			winner = len(conns)
		}
		conns = append(conns, ac)
	}
	c.conns = nil
	return conns, winner
}

// Close closes every connection that has not been transferred.
func (c *Check) Close() error {
	conns, _ := c.TakeAll()
	var first error
	for _, ac := range conns {
		if err := ac.Conn.Close(); err != nil && first == nil {
			first = fmt.Errorf("close tcp connection: %w", err)
		}
	}
	return first
}

func (c *Check) store(conns []AddrConn, winner int) {
	_ = c.Close()
	c.mu.Lock()
	c.conns = conns
	c.winner = winner
	c.mu.Unlock()
}

// run returns the open connections, the winner's index in them, and how long
// the winning dial took. The index is -1 when nothing connected.
func (c *Check) run(ctx context.Context) (check.Result, []AddrConn, int, time.Duration) {
	plans, omitted, early := c.prepare()
	if early != nil {
		return *early, nil, -1, 0
	}
	plans, skipped := c.dropUnroutableV6(ctx, plans)
	if len(plans) == 0 {
		if len(skipped) > 0 {
			return noLocalIPv6(c.target.Port, skipped), nil, -1, 0
		}
		return failEarly(c.target.Port, "no address to dial"), nil, -1, 0
	}
	var pending []dialSpec
	var from []int
	for i, p := range plans {
		if !p.ready {
			pending = append(pending, p.spec)
			from = append(from, i)
		}
	}
	won, dialed, grace := c.execute(ctx, pending)
	var conns []AddrConn
	winner := -1
	for k, res := range dialed {
		if res.conn != nil {
			switch {
			case k == won:
				winner = len(conns)
				conns = append(conns, AddrConn{Address: pending[k].address, Conn: res.conn})
			case c.keep:
				conns = append(conns, AddrConn{Address: pending[k].address, Conn: res.conn})
			default:
				_ = res.conn.Close()
			}
			res.conn = nil
		}
		plans[from[k]].res = res
	}
	attempts, causes := toAttempts(plans)
	det := Details{Port: c.target.Port, Grace: grace, NotTried: skipped, Omitted: omitted, OnlyFamily: c.only}
	var took time.Duration
	if won >= 0 {
		det.Winner = pending[won].family
		det.WinnerAddress = pending[won].address
		took = nonNeg(dialed[won].dur)
	}
	return assemble(det, attempts, causes), conns, winner, took
}

func (c *Check) prepare() ([]planned, int, *check.Result) {
	port := c.target.Port
	if port == "" {
		res := failEarly(port, "missing port")
		return nil, 0, &res
	}
	switch c.dns.Status {
	case check.StatusFail:
		res := skipResult(port, ReasonDNSFailed)
		return nil, 0, &res
	case check.StatusSkip:
		if c.target.IPLiteral {
			spec, err := literalSpec(c.target)
			if err != nil {
				res := failEarly(port, err.Error())
				return nil, 0, &res
			}
			return []planned{{spec: spec}}, 0, nil
		}
		reason := "dns skipped"
		if det, ok := c.dns.Details.(dns.Details); ok && det.Reason != "" {
			reason = det.Reason
		}
		res := skipResult(port, reason)
		return nil, 0, &res
	case check.StatusPass, check.StatusWarn:
		det, ok := c.dns.Details.(dns.Details)
		if !ok {
			res := failEarly(port, "dns details missing")
			return nil, 0, &res
		}
		plans, omitted := plansFromDNS(det, port, c.only)
		if len(plans) == 0 {
			res := noAddress(port, c.only)
			return nil, 0, &res
		}
		return plans, omitted, nil
	default:
		res := failEarly(port, "missing dns result")
		return nil, 0, &res
	}
}

func plansFromDNS(det dns.Details, port, only string) (out []planned, omitted int) {
	add := func(family string, addrs []dns.Address) {
		if only != "" && only != family {
			return
		}
		if len(addrs) > MaxPerFamily {
			omitted += len(addrs) - MaxPerFamily
			addrs = addrs[:MaxPerFamily]
		}
		for _, addr := range addrs {
			out = append(out, planIP(family, addr.IP, port))
		}
	}
	add(FamilyV6, det.Addresses.V6)
	add(FamilyV4, det.Addresses.V4)
	return out, omitted
}

// noAddress is the failure when DNS answered and there is nothing to dial.
func noAddress(port, only string) check.Result {
	res := failEarly(port, "no address to dial")
	if only == "" {
		return res
	}
	res.Summary = "no " + familyName(only) + " address to dial"
	res.Err = errors.New(res.Summary)
	res.Details = Details{Port: port, Attempts: []Attempt{}, OnlyFamily: only}
	return res
}

func planIP(family, ip, port string) planned {
	spec, res, ok := specFromIP(family, ip, port)
	if !ok {
		return planned{spec: spec, res: res, ready: true}
	}
	return planned{spec: spec}
}

func specFromIP(family, ip, port string) (dialSpec, dialResult, bool) {
	bad := func() (dialSpec, dialResult, bool) {
		addr := ip
		if len(addr) > 64 {
			addr = ""
		}
		return dialSpec{family: family, address: addr}, dialResult{
			outcome: OutcomeOther,
			err:     errors.New("invalid address"),
		}, false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return bad()
	}
	network := "tcp6"
	host := parsed.String()
	switch family {
	case FamilyV4:
		v4 := parsed.To4()
		if v4 == nil {
			return bad()
		}
		network = "tcp4"
		host = v4.String()
	case FamilyV6:
		if parsed.To4() != nil {
			return bad()
		}
	default:
		return bad()
	}
	return dialSpec{
		family:  family,
		network: network,
		address: net.JoinHostPort(host, port),
	}, dialResult{}, true
}

func literalSpec(tgt target.Target) (dialSpec, error) {
	if tgt.IP == nil {
		return dialSpec{}, errors.New("ip literal missing address")
	}
	host := tgt.IP.String()
	family := FamilyV6
	network := "tcp6"
	if v4 := tgt.IP.To4(); v4 != nil {
		family = FamilyV4
		network = "tcp4"
		host = v4.String()
	}
	if tgt.Zone != "" {
		host += "%" + tgt.Zone
	}
	return dialSpec{
		family:  family,
		network: network,
		address: net.JoinHostPort(host, tgt.Port),
	}, nil
}

func toAttempts(plans []planned) ([]Attempt, []error) {
	attempts := make([]Attempt, 0, len(plans))
	causes := make([]error, 0, len(plans))
	for _, p := range plans {
		a := Attempt{
			Family:   p.spec.family,
			Address:  p.spec.address,
			Outcome:  p.res.outcome,
			Duration: nonNeg(p.res.dur),
		}
		if p.res.err != nil {
			a.Error = p.res.err.Error()
		}
		attempts = append(attempts, a)
		causes = append(causes, p.res.err)
	}
	return attempts, causes
}

// assemble finishes det with the attempts and derives the status, code, and summary.
func assemble(det Details, attempts []Attempt, causes []error) check.Result {
	status := statusOf(attempts)
	summary := summaryOf(attempts, det.Winner)
	if len(det.NotTried) > 0 {
		summary += ", " + notTriedClause(det.NotTried)
	}
	if det.Omitted > 0 {
		summary += fmt.Sprintf(", %d more not dialed", det.Omitted)
	}
	det.Attempts = append([]Attempt{}, attempts...)
	var err error
	if status != check.StatusPass {
		err = causeErr(summary, attempts, causes)
	}
	return check.Result{
		Name:    "tcp",
		Code:    CodeFor(attempts),
		Summary: summary,
		Status:  status,
		Details: det,
		Err:     err,
	}
}

// CodeFor is the TCP code for a set of dials.
func CodeFor(attempts []Attempt) string {
	if len(attempts) == 0 {
		return "tcp.no_address"
	}
	v6, v4 := tallyOf(attempts, FamilyV6), tallyOf(attempts, FamilyV4)
	good, total := v6.good+v4.good, v6.total+v4.total
	switch {
	case good == total:
		return "tcp.ok"
	case good == 0 && v6.outcome == v4.outcome && v6.outcome != "":
		return "tcp." + v6.outcome
	case good == 0 && v6.total == 0 && v4.outcome != "":
		return "tcp." + v4.outcome
	case good == 0 && v4.total == 0 && v6.outcome != "":
		return "tcp." + v6.outcome
	case good == 0:
		return "tcp.both"
	case v6.good == 0 && v6.outcome != "" && v4.good == v4.total:
		return "tcp." + FamilyV6 + "_" + v6.outcome
	case v4.good == 0 && v4.outcome != "" && v6.good == v6.total:
		return "tcp." + FamilyV4 + "_" + v4.outcome
	default:
		return "tcp.partial"
	}
}

// tally is one family's dials. outcome is set when every failure was the same.
type tally struct {
	family  string
	total   int
	good    int
	outcome string
	fastest time.Duration
	bad     []Attempt
}

func tallyOf(attempts []Attempt, family string) tally {
	t := tally{family: family}
	for _, a := range attempts {
		if a.Family != family {
			continue
		}
		t.total++
		if a.Outcome == OutcomeConnected {
			if t.good == 0 || a.Duration < t.fastest {
				t.fastest = a.Duration
			}
			t.good++
			continue
		}
		t.bad = append(t.bad, a)
	}
	for i, a := range t.bad {
		if i > 0 && a.Outcome != t.outcome {
			t.outcome = ""
			break
		}
		t.outcome = a.Outcome
	}
	return t
}

func statusOf(attempts []Attempt) check.Status {
	if len(attempts) == 0 {
		return check.StatusFail
	}
	connected, failed := 0, 0
	for _, a := range attempts {
		if a.Outcome == OutcomeConnected {
			connected++
		} else {
			failed++
		}
	}
	switch {
	case connected > 0 && failed == 0:
		return check.StatusPass
	case connected > 0:
		return check.StatusWarn
	default:
		return check.StatusFail
	}
}

func summaryOf(attempts []Attempt, winner string) string {
	v6, v4 := tallyOf(attempts, FamilyV6), tallyOf(attempts, FamilyV4)
	switch {
	case v6.total == 0 && v4.total == 0:
		return "no address to dial"
	case v6.total == 0:
		return v4.clause()
	case v4.total == 0:
		return v6.clause()
	case v6.good+v4.good == 0 && v6.outcome == v4.outcome && sameFailureTail(v6.outcome):
		return "IPv4 and IPv6 " + failureTail(v6.outcome)
	}
	// The family with trouble comes first. With no trouble, the winner does.
	first, second := v6, v4
	switch {
	case len(v6.bad) == 0 && len(v4.bad) > 0,
		len(v6.bad) == 0 && len(v4.bad) == 0 && winner == FamilyV4:
		first, second = v4, v6
	}
	return first.clause() + ", " + second.clause()
}

func (t tally) clause() string {
	if t.total == 1 {
		if t.good == 1 {
			return clause(Attempt{Family: t.family, Outcome: OutcomeConnected, Duration: t.fastest})
		}
		return clause(t.bad[0])
	}
	name := familyName(t.family)
	switch {
	case t.good == t.total:
		return fmt.Sprintf("%s reachable on %s addresses (%dms)", name, every(t.total), t.fastest.Milliseconds())
	case t.good == 0 && t.outcome != "":
		return fmt.Sprintf("%s %s on %s addresses", name, failureTail(t.outcome), every(t.total))
	case t.good == 0:
		return fmt.Sprintf("%s failed on %s addresses", name, every(t.total))
	}
	out := fmt.Sprintf("%s reachable on %d of %d addresses (%dms), %s %s", name, t.good, t.total,
		t.fastest.Milliseconds(), hostOf(t.bad[0].Address), failureTail(t.bad[0].Outcome))
	if more := len(t.bad) - 1; more > 0 {
		out += fmt.Sprintf(" and %d more failed", more)
	}
	return out
}

func every(n int) string {
	if n == 2 {
		return "both"
	}
	return fmt.Sprintf("all %d", n)
}

func familyName(family string) string {
	if family == FamilyV6 {
		return "IPv6"
	}
	return "IPv4"
}

func sameFailureTail(outcome string) bool {
	switch outcome {
	case OutcomeTimeout, OutcomeRefused, OutcomeNetworkUnreachable, OutcomeHostUnreachable:
		return true
	default:
		return false
	}
}

func clause(a Attempt) string {
	name := familyName(a.Family)
	switch a.Outcome {
	case OutcomeConnected:
		return fmt.Sprintf("%s reachable (%dms)", name, a.Duration.Milliseconds())
	case OutcomeTimeout:
		return name + " timed out"
	case OutcomeRefused:
		return name + " connection refused"
	case OutcomeNetworkUnreachable:
		return name + " network unreachable"
	case OutcomeHostUnreachable:
		return name + " host unreachable"
	case OutcomeNoResponse:
		return fmt.Sprintf("%s no response within %dms (not waited full timeout)", name, a.Duration.Milliseconds())
	default:
		return name + " dial failed"
	}
}

func failureTail(outcome string) string {
	switch outcome {
	case OutcomeTimeout:
		return "timed out"
	case OutcomeRefused:
		return "connection refused"
	case OutcomeNetworkUnreachable:
		return "network unreachable"
	case OutcomeHostUnreachable:
		return "host unreachable"
	case OutcomeNoResponse:
		return "did not respond in time"
	default:
		return "dial failed"
	}
}

func causeErr(summary string, attempts []Attempt, causes []error) error {
	for i, a := range attempts {
		if a.Outcome == OutcomeConnected {
			continue
		}
		if i < len(causes) && causes[i] != nil {
			return fmt.Errorf("%s: %w", summary, causes[i])
		}
		if a.Error != "" {
			return fmt.Errorf("%s: %s", summary, a.Error)
		}
	}
	return errors.New(summary)
}

func skipResult(port, reason string) check.Result {
	return check.Result{
		Name:    "tcp",
		Code:    "tcp.skipped",
		Summary: "skipped: " + reason,
		Status:  check.StatusSkip,
		Details: Details{Port: port, Attempts: []Attempt{}, Reason: reason},
	}
}

func failEarly(port, summary string) check.Result {
	code := "tcp.failed"
	if summary == "no address to dial" {
		code = "tcp.no_address"
	}
	return check.Result{
		Name:    "tcp",
		Code:    code,
		Summary: summary,
		Status:  check.StatusFail,
		Err:     errors.New(summary),
		Details: Details{Port: port, Attempts: []Attempt{}},
	}
}

func (c *Check) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func (c *Check) since(start time.Time) time.Duration {
	d := c.now().Sub(start)
	if d < 0 {
		return 0
	}
	return d
}

func nonNeg(d time.Duration) time.Duration {
	if d < 0 {
		return 0
	}
	return d
}
