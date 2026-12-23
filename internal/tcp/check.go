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

	graceFloor = 250 * time.Millisecond
	graceCeil  = time.Second
)

// Dialer opens one TCP connection. network is tcp4 or tcp6.
// The address is an IP and port, so the dial must not resolve a name.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Attempt is one family's dial, successful or not.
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
	// Grace is the grace window that cut off the losing dial. Zero otherwise.
	Grace time.Duration `json:"-"`
	// Attempts are the dials, IPv6 first when both families were considered.
	Attempts []Attempt `json:"attempts"`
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

	nowFn   func() time.Time
	afterFn func(time.Duration) <-chan time.Time
	untilFn func(time.Time) time.Duration

	mu   sync.Mutex
	conn net.Conn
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

// Run dials the first address of each family. A failure is a Result, not a Go error.
// The winning connection stays open until Conn or Close.
func (c *Check) Run(ctx context.Context) check.Result {
	if ctx == nil {
		ctx = context.Background()
	}
	if c.dialer == nil {
		c.dialer = &net.Dialer{}
	}
	start := c.now()
	res, conn := c.run(ctx)
	res.Duration = c.since(start)
	if conn != nil {
		c.store(conn)
	}
	return res
}

// Conn transfers the winning connection. The caller must close it.
// A second call returns nil, and so does a run that did not connect.
func (c *Check) Conn() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	conn := c.conn
	c.conn = nil
	return conn
}

// Close closes the winning connection if Conn has not taken it.
func (c *Check) Close() error {
	conn := c.Conn()
	if conn == nil {
		return nil
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close tcp connection: %w", err)
	}
	return nil
}

func (c *Check) store(conn net.Conn) {
	c.mu.Lock()
	old := c.conn
	c.conn = conn
	c.mu.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func (c *Check) run(ctx context.Context) (check.Result, net.Conn) {
	plans, early := c.prepare()
	if early != nil {
		return *early, nil
	}
	plans, skipped := c.dropUnroutableV6(ctx, plans)
	if len(plans) == 0 {
		if len(skipped) > 0 {
			return noLocalIPv6(c.target.Port, skipped), nil
		}
		res := failEarly(c.target.Port, "no address to dial")
		return res, nil
	}
	pending := make([]dialSpec, 0, len(plans))
	for _, p := range plans {
		if !p.ready {
			pending = append(pending, p.spec)
		}
	}
	winner, dialed, grace := c.execute(ctx, pending)
	for i := range plans {
		if plans[i].ready {
			continue
		}
		plans[i].res = dialed[plans[i].spec.family]
	}
	attempts, causes := toAttempts(plans)
	res := assemble(c.target.Port, attempts, causes, winner, grace, skipped)
	var conn net.Conn
	if winner != "" {
		conn = dialed[winner].conn
	}
	return res, conn
}

func (c *Check) prepare() ([]planned, *check.Result) {
	port := c.target.Port
	if port == "" {
		res := failEarly(port, "missing port")
		return nil, &res
	}
	switch c.dns.Status {
	case check.StatusFail:
		res := skipResult(port, ReasonDNSFailed)
		return nil, &res
	case check.StatusSkip:
		if c.target.IPLiteral {
			spec, err := literalSpec(c.target)
			if err != nil {
				res := failEarly(port, err.Error())
				return nil, &res
			}
			return []planned{{spec: spec}}, nil
		}
		reason := "dns skipped"
		if det, ok := c.dns.Details.(dns.Details); ok && det.Reason != "" {
			reason = det.Reason
		}
		res := skipResult(port, reason)
		return nil, &res
	case check.StatusPass, check.StatusWarn:
		det, ok := c.dns.Details.(dns.Details)
		if !ok {
			res := failEarly(port, "dns details missing")
			return nil, &res
		}
		plans := plansFromDNS(det, port)
		if len(plans) == 0 {
			res := failEarly(port, "no address to dial")
			return nil, &res
		}
		return plans, nil
	default:
		res := failEarly(port, "missing dns result")
		return nil, &res
	}
}

func plansFromDNS(det dns.Details, port string) []planned {
	var out []planned
	if len(det.Addresses.V6) > 0 {
		out = append(out, planIP(FamilyV6, det.Addresses.V6[0].IP, port))
	}
	if len(det.Addresses.V4) > 0 {
		out = append(out, planIP(FamilyV4, det.Addresses.V4[0].IP, port))
	}
	return out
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

func assemble(port string, attempts []Attempt, causes []error, winner string, grace time.Duration, notTried []string) check.Result {
	status := statusOf(attempts)
	summary := summaryOf(attempts, winner)
	if len(notTried) > 0 {
		note := notTriedClause(notTried)
		if summary != "" {
			summary += ", " + note
		} else {
			summary = note
		}
	}
	cp := make([]Attempt, len(attempts))
	copy(cp, attempts)
	det := Details{
		Port:     port,
		Winner:   winner,
		Attempts: cp,
	}
	if len(notTried) > 0 {
		det.NotTried = append([]string(nil), notTried...)
	}
	if grace > 0 {
		det.Grace = grace
	}
	var err error
	if status == check.StatusFail || status == check.StatusWarn {
		err = causeErr(summary, attempts, causes)
	}
	return check.Result{
		Name:    "tcp",
		Code:    tcpCode(attempts),
		Summary: summary,
		Status:  status,
		Details: det,
		Err:     err,
	}
}

func tcpCode(attempts []Attempt) string {
	if len(attempts) == 0 {
		return "tcp.no_address"
	}
	var bad []Attempt
	good := 0
	for _, a := range attempts {
		if a.Outcome == OutcomeConnected {
			good++
			continue
		}
		bad = append(bad, a)
	}
	if len(bad) == 0 {
		return "tcp.ok"
	}
	if good > 0 && len(bad) == 1 {
		fam := FamilyV4
		if bad[0].Family == FamilyV6 {
			fam = FamilyV6
		}
		return "tcp." + fam + "_" + bad[0].Outcome
	}
	if len(bad) >= 2 && bad[0].Outcome != bad[1].Outcome {
		return "tcp.both"
	}
	return "tcp." + bad[0].Outcome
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
	if len(attempts) == 0 {
		return "no address to dial"
	}
	if len(attempts) == 1 {
		return clause(attempts[0])
	}
	var ok, bad []Attempt
	for _, a := range attempts {
		if a.Outcome == OutcomeConnected {
			ok = append(ok, a)
		} else {
			bad = append(bad, a)
		}
	}
	switch {
	case len(ok) == 2:
		first, second := ok[0], ok[1]
		if second.Family == winner {
			first, second = second, first
		}
		return clause(first) + ", " + clause(second)
	case len(ok) == 1 && len(bad) >= 1:
		return clause(bad[0]) + ", " + clause(ok[0])
	case len(bad) == 2 && bad[0].Outcome == bad[1].Outcome && sameFailureTail(bad[0].Outcome):
		return "IPv4 and IPv6 " + failureTail(bad[0].Outcome)
	default:
		return clause(attempts[0]) + ", " + clause(attempts[1])
	}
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
	name := "IPv4"
	if a.Family == FamilyV6 {
		name = "IPv6"
	}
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
