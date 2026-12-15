package dns

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/target"
)

const (
	// TypeA is a host address query.
	TypeA RRType = 1
	// TypeAAAA is an IPv6 host address query.
	TypeAAAA RRType = 28

	// ClassOK means the query returned one or more addresses.
	ClassOK = "ok"
	// ClassNodata means the name exists and has no records of that type.
	ClassNodata = "nodata"
	// ClassNXDOMAIN means the name does not exist.
	ClassNXDOMAIN = "nxdomain"
	// ClassServfail means the resolver returned SERVFAIL, REFUSED, or another error RCODE.
	ClassServfail = "servfail"
	// ClassTimeout means the lookup hit the context deadline or was cancelled.
	ClassTimeout = "timeout"
	// ClassNetwork means the socket to the resolver failed or the message was unusable.
	ClassNetwork = "network"
	// ClassCNAMELoop means a CNAME target repeated.
	ClassCNAMELoop = "cname_loop"
	// ClassCNAMELimit means the CNAME chain was longer than 8.
	ClassCNAMELimit = "cname_limit"
	// ClassDegradedNotFound means the system resolver reported not-found and could not split NXDOMAIN from NODATA.
	ClassDegradedNotFound = "degraded_notfound"

	// ReasonIPLiteral is the Details.Reason set when the target is not looked up.
	ReasonIPLiteral = "ip literal"

	degradedNote = "classification degraded: the system resolver does not report NXDOMAIN versus NODATA, record TTLs, or the CNAME chain"
)

// RRType is a DNS query type the check requests.
type RRType uint16

// Resolver looks up one record type. Implementations must return when ctx ends.
type Resolver interface {
	Lookup(ctx context.Context, name string, qtype RRType) Answer
}

// Answer is one family lookup.
type Answer struct {
	// Addrs are the addresses of this type. TTL is nil when the resolver cannot report it.
	Addrs []Address
	// Chain is the CNAME targets in order, not including the queried name.
	Chain []string
	// RCode is the DNS RCODE name, or empty when no message arrived.
	RCode string
	// Class is one of the Class constants.
	Class string
	// Resolver is the server that produced this answer, or "system".
	Resolver string
	// Duration is how long this family took.
	Duration time.Duration
	// Err is the transport or context error. An RCODE failure leaves it nil.
	Err error
}

// Address is one A or AAAA record.
type Address struct {
	// IP is the address text.
	IP string `json:"ip"`
	// TTL is the record TTL in seconds. Nil means the resolver did not report one.
	TTL *uint32 `json:"ttl,omitempty"`
}

// Addresses groups records by family.
type Addresses struct {
	// V4 are the A records.
	V4 []Address `json:"v4"`
	// V6 are the AAAA records.
	V6 []Address `json:"v6"`
}

// Query is one A or AAAA lookup, including a failure.
type Query struct {
	// Type is A or AAAA.
	Type string `json:"type"`
	// RCode is the DNS RCODE name, or empty when no message arrived.
	RCode string `json:"rcode,omitempty"`
	// Class is one of the Class constants.
	Class string `json:"class"`
	// Duration is how long this query took.
	Duration time.Duration `json:"-"`
	// Resolver is the server that answered this query.
	Resolver string `json:"resolver,omitempty"`
	// Error is the transport error text, when there is one.
	Error string `json:"error,omitempty"`
}

// Details is the DNS Result.Details value.
type Details struct {
	// Addresses are the records that came back, grouped by family.
	Addresses Addresses `json:"addresses"`
	// CNAMEChain is the CNAME targets in order, not including the queried name.
	CNAMEChain []string `json:"cname_chain"`
	// Resolver is the server that answered the A query, otherwise the AAAA query.
	Resolver string `json:"resolver,omitempty"`
	// Queries are the A query and then the AAAA query.
	Queries []Query `json:"queries"`
	// Degraded is set when the system resolver hid RCODE, TTL, or the CNAME chain.
	Degraded bool `json:"degraded,omitempty"`
	// QueriedName is the ASCII name that was looked up.
	QueriedName string `json:"queried_name,omitempty"`
	// Note explains a degraded classification or another caveat.
	Note string `json:"note,omitempty"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason,omitempty"`
}

// Check is the DNS phase.
type Check struct {
	target   target.Target
	resolver Resolver
	degraded bool
}

// New returns a DNS check that uses r. The caller keeps r for tests.
// Production code uses NewSystem.
func New(tgt target.Target, r Resolver) *Check {
	return &Check{target: tgt, resolver: r}
}

// Name returns the stable phase id.
func (c *Check) Name() string { return "dns" }

// Resolver returns the resolver this check uses.
// HTTP redirects look up other origins through it so both phases share --dns-server.
func (c *Check) Resolver() Resolver {
	if c == nil {
		return nil
	}
	return c.resolver
}

// Run looks up the target. An IP literal is SKIP. A cancelled ctx is a timeout.
func (c *Check) Run(ctx context.Context) check.Result {
	start := time.Now()
	if c.target.IPLiteral {
		return skipIP(time.Since(start))
	}
	name := c.target.ASCIIHost
	if name == "" || c.resolver == nil {
		return failInvalid(time.Since(start))
	}
	if err := ctx.Err(); err != nil {
		ans := Answer{Class: ClassTimeout, Err: err}
		return buildResult(name, ans, ans, c.degraded, time.Since(start))
	}
	var aAns, aaaaAns Answer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		aAns = c.resolver.Lookup(ctx, name, TypeA)
	}()
	go func() {
		defer wg.Done()
		aaaaAns = c.resolver.Lookup(ctx, name, TypeAAAA)
	}()
	wg.Wait()
	return buildResult(name, aAns, aaaaAns, c.degraded, time.Since(start))
}

func skipIP(d time.Duration) check.Result {
	return check.Result{
		Name:     "dns",
		Code:     "dns.ip_literal",
		Summary:  "skipped: target is an IP literal",
		Status:   check.StatusSkip,
		Duration: d,
		Details: Details{
			Addresses:  Addresses{V4: []Address{}, V6: []Address{}},
			CNAMEChain: []string{},
			Queries:    []Query{},
			Reason:     ReasonIPLiteral,
		},
	}
}

func failInvalid(d time.Duration) check.Result {
	const summary = "invalid target host"
	return check.Result{
		Name:     "dns",
		Code:     "dns.invalid",
		Summary:  summary,
		Status:   check.StatusFail,
		Duration: d,
		Err:      errors.New(summary),
		Details: Details{
			Addresses:  Addresses{V4: []Address{}, V6: []Address{}},
			CNAMEChain: []string{},
			Queries:    []Query{},
		},
	}
}

func buildResult(name string, a, aaaa Answer, degraded bool, d time.Duration) check.Result {
	a = normalize(a)
	aaaa = normalize(aaaa)
	status, summary := classify(a, aaaa)
	code := dnsCode(a, aaaa, status)
	det := Details{
		Addresses: Addresses{
			V4: orEmptyAddr(a.Addrs),
			V6: orEmptyAddr(aaaa.Addrs),
		},
		CNAMEChain:  orEmptyStr(pickChain(a, aaaa)),
		Resolver:    pickResolver(a, aaaa),
		Queries:     []Query{queryOf("A", a), queryOf("AAAA", aaaa)},
		Degraded:    degraded,
		QueriedName: name,
	}
	if degraded {
		det.Note = degradedNote
	}
	var err error
	if status == check.StatusFail || status == check.StatusWarn {
		err = phaseError(status, summary, a, aaaa)
	}
	return check.Result{
		Name:     "dns",
		Code:     code,
		Summary:  summary,
		Status:   status,
		Details:  det,
		Duration: d,
		Err:      err,
	}
}

func normalize(a Answer) Answer {
	if a.Class == "" {
		a.Class = ClassNetwork
		if a.Err == nil {
			a.Err = errors.New("dns lookup returned no classification")
		}
	}
	if a.Class == ClassOK && len(a.Addrs) == 0 {
		a.Class = ClassNodata
	}
	if a.Class != ClassOK {
		a.Addrs = nil
	}
	return a
}

func classify(a, aaaa Answer) (check.Status, string) {
	switch {
	case a.Class == ClassOK && aaaa.Class == ClassOK:
		return check.StatusPass, "A and AAAA records resolved"
	case a.Class == ClassOK && missingFamily(aaaa):
		return check.StatusPass, "A record resolved; no AAAA record"
	case aaaa.Class == ClassOK && missingFamily(a):
		return check.StatusPass, "AAAA record resolved; no A record"
	case a.Class == ClassOK:
		return check.StatusWarn, warnSummary("A", "AAAA", aaaa)
	case aaaa.Class == ClassOK:
		return check.StatusWarn, warnSummary("AAAA", "A", a)
	default:
		return check.StatusFail, failSummary(a, aaaa)
	}
}

func dnsCode(a, aaaa Answer, status check.Status) string {
	switch status {
	case check.StatusPass:
		return "dns.ok"
	case check.StatusWarn:
		return "dns.partial"
	}
	if a.Class == aaaa.Class {
		switch a.Class {
		case ClassNXDOMAIN:
			return "dns.nxdomain"
		case ClassNodata:
			return "dns.nodata"
		case ClassTimeout:
			return "dns.timeout"
		case ClassNetwork:
			return "dns.network"
		case ClassServfail:
			if a.RCode == "REFUSED" && aaaa.RCode == "REFUSED" {
				return "dns.refused"
			}
			return "dns.servfail"
		case ClassCNAMELoop:
			return "dns.cname_loop"
		case ClassCNAMELimit:
			return "dns.cname_limit"
		case ClassDegradedNotFound:
			return "dns.degraded"
		}
	}
	return "dns.mixed"
}

func missingFamily(a Answer) bool {
	return a.Class == ClassNodata || a.Class == ClassDegradedNotFound
}

func warnSummary(okType, badType string, bad Answer) string {
	switch bad.Class {
	case ClassTimeout:
		return okType + " record resolved; " + badType + " lookup timed out"
	case ClassNetwork:
		return okType + " record resolved; " + badType + " network error"
	case ClassServfail:
		if bad.RCode == "REFUSED" {
			return okType + " record resolved; " + badType + " REFUSED"
		}
		return okType + " record resolved; " + badType + " SERVFAIL"
	case ClassNXDOMAIN:
		return okType + " record resolved; " + badType + " NXDOMAIN"
	case ClassCNAMELoop:
		return okType + " record resolved; " + badType + " CNAME loop"
	case ClassCNAMELimit:
		return okType + " record resolved; " + badType + " CNAME chain too long"
	default:
		return okType + " record resolved; " + badType + " " + familyProblem(bad)
	}
}

func failSummary(a, aaaa Answer) string {
	if a.Class == aaaa.Class {
		switch a.Class {
		case ClassNXDOMAIN:
			return "NXDOMAIN: name does not exist"
		case ClassNodata:
			return "NODATA: name has no address records"
		case ClassTimeout:
			return "DNS lookup timed out"
		case ClassNetwork:
			return "network error talking to the DNS resolver"
		case ClassServfail:
			if a.RCode != "" && a.RCode == aaaa.RCode {
				return "DNS server returned " + a.RCode
			}
			return "DNS server returned SERVFAIL"
		case ClassCNAMELoop:
			return "CNAME loop"
		case ClassCNAMELimit:
			return "CNAME chain exceeded 8 hops"
		case ClassDegradedNotFound:
			return "name not found; classification degraded"
		}
	}
	return "A " + familyProblem(a) + "; AAAA " + familyProblem(aaaa)
}

func familyProblem(a Answer) string {
	switch a.Class {
	case ClassNXDOMAIN:
		return "NXDOMAIN"
	case ClassNodata:
		return "NODATA"
	case ClassTimeout:
		return "lookup timed out"
	case ClassNetwork:
		return "network error"
	case ClassServfail:
		if a.RCode == "REFUSED" {
			return "REFUSED"
		}
		return "SERVFAIL"
	case ClassCNAMELoop:
		return "CNAME loop"
	case ClassCNAMELimit:
		return "CNAME chain too long"
	case ClassDegradedNotFound:
		return "name not found"
	default:
		return a.Class
	}
}

func phaseError(status check.Status, summary string, a, aaaa Answer) error {
	var underlying error
	switch {
	case status == check.StatusWarn && a.Class == ClassOK:
		underlying = aaaa.Err
	case status == check.StatusWarn:
		underlying = a.Err
	case a.Err != nil:
		underlying = a.Err
	default:
		underlying = aaaa.Err
	}
	if underlying == nil {
		return errors.New(summary)
	}
	return fmt.Errorf("%s: %w", summary, underlying)
}

func queryOf(rr string, a Answer) Query {
	q := Query{
		Type:     rr,
		RCode:    a.RCode,
		Class:    a.Class,
		Duration: a.Duration,
		Resolver: a.Resolver,
	}
	if a.Err != nil {
		q.Error = a.Err.Error()
	}
	return q
}

func pickResolver(a, aaaa Answer) string {
	if a.Resolver != "" {
		return a.Resolver
	}
	return aaaa.Resolver
}

func pickChain(a, aaaa Answer) []string {
	if len(a.Chain) > 0 && (a.Class == ClassOK || aaaa.Class != ClassOK || chainsEqual(a.Chain, aaaa.Chain)) {
		return a.Chain
	}
	if len(aaaa.Chain) > 0 {
		return aaaa.Chain
	}
	return a.Chain
}

func chainsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func orEmptyAddr(in []Address) []Address {
	if len(in) == 0 {
		return []Address{}
	}
	out := make([]Address, len(in))
	copy(out, in)
	return out
}

func orEmptyStr(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}
