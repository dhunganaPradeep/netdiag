package httpdiag

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

// Options configures the HTTP phase. A zero MaxRedirects pointer follows DefaultMaxRedirects.
type Options struct {
	// Method is GET or HEAD. Empty means GET.
	Method string
	// Headers are extra request headers. Names must already be valid tokens.
	Headers []Header
	// MaxRedirects is how many redirects to follow. Nil means DefaultMaxRedirects.
	// Zero follows none, and the first 3xx fails the hop limit.
	MaxRedirects *int
	// NoFollow stops at the first response. A final 3xx is a warning.
	NoFollow bool
	// Insecure downgrades a verification failure on a fresh hop. Verification still runs.
	Insecure bool
	// Roots is the trust store for a fresh TLS hop. Nil uses the system pool.
	Roots *x509.CertPool
	// Resolver looks up a redirect target. Nil fails a hop that needs a name.
	Resolver dns.Resolver
	// Family is tcp.FamilyV4 or tcp.FamilyV6 when redirect hops must stay on one
	// family. Empty dials both.
	Family string
	// Now is the clock for Date skew and fresh TLS verification. Nil means time.Now.
	Now func() time.Time
	// Getenv reads proxy variables. Nil means os.Getenv.
	// Values are not copied into the result.
	Getenv func(string) string
}

// Check is the HTTP phase. Run sends one request and follows redirects.
// The TCP or TLS check keeps the socket until Run takes it.
type Check struct {
	target   target.Target
	rawURL   string
	tcp      check.Result
	tcpCheck *tcp.Check
	tls      check.Result
	tlsCheck *tlsdiag.Check
	opts     Options

	mu   sync.Mutex
	tr   *http.Transport
	dial *dialer
}

// New returns an HTTP check for rawURL. rawURL keeps the path, query, and userinfo.
// tcpCheck and tlsCheck are the earlier phases. Run takes one of their connections.
func New(tgt target.Target, rawURL string, tcpResult check.Result, tcpCheck *tcp.Check, tlsResult check.Result, tlsCheck *tlsdiag.Check, opts Options) *Check {
	return &Check{
		target:   tgt,
		rawURL:   rawURL,
		tcp:      tcpResult,
		tcpCheck: tcpCheck,
		tls:      tlsResult,
		tlsCheck: tlsCheck,
		opts:     opts,
	}
}

// Name returns the stable phase id.
func (c *Check) Name() string { return "http" }

// Run sends the request. A failure is a Result, not a Go error.
// The caller bounds ctx by --timeout and the time left under --overall-timeout.
func (c *Check) Run(ctx context.Context) check.Result {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	res := c.execute(ctx)
	res.Duration = time.Since(start)
	if res.Status == check.StatusSkip {
		return res
	}
	res.Summary = withDuration(res.Summary, res.Duration)
	if d, ok := res.Details.(Details); ok {
		d.Total = nonNeg(res.Duration)
		res.Details = d
	}
	return res
}

// Close closes a connection this check still holds, and any idle connection the transport kept.
func (c *Check) Close() error {
	c.mu.Lock()
	tr := c.tr
	d := c.dial
	c.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
	if d != nil {
		return d.Close()
	}
	return nil
}

func (c *Check) execute(ctx context.Context) check.Result {
	method, err := ValidateMethod(c.opts.Method)
	if err != nil {
		return failEarly(err.Error(), err)
	}
	useTLS, skipReason, early := c.gate()
	if early != nil {
		return *early
	}
	if skipReason != "" {
		return assemble(outcome{skipped: skipReason})
	}
	if err := ctx.Err(); err != nil {
		return assemble(c.baseOutcome(method, err))
	}
	conn, fail := c.take(useTLS)
	if fail != nil {
		return *fail
	}
	req, err := c.request(ctx, method)
	if err != nil {
		_ = conn.Close()
		return failEarly("invalid URL", errors.New("invalid URL"))
	}
	rec := &recorder{}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), rec.clientTrace()))
	d := &dialer{
		addr:     requestAddr(req.URL.Hostname(), req.URL.Port(), req.URL.Scheme),
		wantTLS:  useTLS,
		conn:     conn,
		resolver: c.opts.Resolver,
		family:   c.opts.Family,
		tlsOpts: tlsdiag.Options{
			Insecure: c.opts.Insecure,
			Roots:    c.opts.Roots,
			Now:      c.opts.Now,
		},
		rec: rec,
	}
	tr := &http.Transport{
		Proxy:             nil, // connect directly; a proxy would hide the path this tool is measuring
		ForceAttemptHTTP2: true,
		DialContext:       d.DialContext,
		DialTLSContext:    d.DialTLSContext,
	}
	c.mu.Lock()
	c.tr = tr
	c.dial = d
	c.mu.Unlock()
	defer func() { _ = c.Close() }()

	follow := &follower{limit: redirectLimit(c.opts), noFollow: c.opts.NoFollow}
	follow.note(req.URL)
	follow.track.Observe(req.URL)
	client := &http.Client{
		Transport:     hopTransport{base: tr, rec: rec},
		CheckRedirect: follow.redirect,
	}
	resp, err := client.Do(req)
	if resp != nil && resp.Body != nil {
		_, _ = io.CopyN(io.Discard, resp.Body, maxBodyDrain)
		_ = resp.Body.Close()
	}
	hops, code, proto, hdr, have := rec.snapshot()
	if err == nil && !have {
		err = errors.New("request failed")
	}
	out := c.baseOutcome(method, nil)
	out.hops = hops
	out.downgrade = follow.downgrade
	out.transport = err
	if have {
		out.haveResp = true
		out.code = code
		out.proto = proto
		out.header = hdr
	}
	return assemble(out)
}

func (c *Check) baseOutcome(method string, transport error) outcome {
	names := proxyVars(c.opts.Getenv)
	return outcome{
		method:    method,
		proxy:     proxyNoteFrom(names),
		proxyEnv:  names,
		now:       c.opts.now(),
		transport: transport,
	}
}

func (c *Check) request(ctx context.Context, method string) (*http.Request, error) {
	u, err := url.Parse(c.rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != target.SchemeHTTP && u.Scheme != target.SchemeHTTPS) {
		return nil, errors.New("invalid URL")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid URL")
	}
	for _, h := range c.opts.Headers {
		req.Header.Add(h.Name, h.Value)
	}
	return req, nil
}

func (c *Check) take(useTLS bool) (net.Conn, *check.Result) {
	var conn net.Conn
	if useTLS {
		if c.tlsCheck == nil {
			res := failEarly("connection was not available", errors.New("connection was not available"))
			return nil, &res
		}
		conn = c.tlsCheck.Conn()
	} else {
		if c.tcpCheck == nil {
			res := failEarly("connection was not available", errors.New("connection was not available"))
			return nil, &res
		}
		conn = c.tcpCheck.Conn()
	}
	if conn == nil {
		res := failEarly("connection was not available", errors.New("connection was not available"))
		return nil, &res
	}
	return conn, nil
}

func (c *Check) gate() (useTLS bool, skipReason string, early *check.Result) {
	switch c.tls.Status {
	case check.StatusFail:
		return false, "tls failed", nil
	case check.StatusSkip:
		reason := detailReason(c.tls.Details)
		if reason == tlsdiag.ReasonHTTP || (reason == "" && c.target.Scheme == target.SchemeHTTP) {
			return c.tcpReady()
		}
		if reason == "" {
			reason = "tls skipped"
		}
		return false, reason, nil
	case check.StatusPass, check.StatusWarn:
		if c.target.Scheme == target.SchemeHTTP {
			return c.tcpReady()
		}
		return true, "", nil
	default:
		res := failEarly("missing tls result", errors.New("missing tls result"))
		return false, "", &res
	}
}

func (c *Check) tcpReady() (bool, string, *check.Result) {
	switch c.tcp.Status {
	case check.StatusPass, check.StatusWarn:
		return false, "", nil
	case check.StatusFail:
		return false, "tcp failed", nil
	case check.StatusSkip:
		reason := detailReason(c.tcp.Details)
		if reason == "" {
			reason = "tcp skipped"
		}
		return false, reason, nil
	default:
		res := failEarly("missing tcp result", errors.New("missing tcp result"))
		return false, "", &res
	}
}

func detailReason(v any) string {
	switch d := v.(type) {
	case tlsdiag.Details:
		return d.Reason
	case tcp.Details:
		return d.Reason
	default:
		return ""
	}
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func redirectLimit(opts Options) int {
	if opts.MaxRedirects == nil || *opts.MaxRedirects < 0 {
		return DefaultMaxRedirects
	}
	return *opts.MaxRedirects
}

func failEarly(summary string, err error) check.Result {
	return check.Result{
		Name:    "http",
		Code:    "http.failed",
		Summary: summary,
		Status:  check.StatusFail,
		Err:     err,
		Details: Details{},
	}
}

type follower struct {
	limit     int
	noFollow  bool
	track     redirect.Track
	sawHTTPS  bool
	downgrade bool
	stripped  bool
}

func (f *follower) note(u *url.URL) {
	if u == nil {
		return
	}
	if strings.EqualFold(u.Scheme, "https") {
		f.sawHTTPS = true
	}
	if f.sawHTTPS && strings.EqualFold(u.Scheme, "http") {
		f.downgrade = true
	}
}

func (f *follower) redirect(req *http.Request, via []*http.Request) error {
	if req == nil || req.URL == nil || len(via) == 0 || via[0] == nil || via[0].URL == nil {
		return errLimit
	}
	if f.noFollow {
		f.note(req.URL)
		return http.ErrUseLastResponse
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != target.SchemeHTTP && scheme != target.SchemeHTTPS {
		return errors.New("unsupported redirect scheme")
	}
	f.note(req.URL)
	if f.track.Observe(req.URL) {
		return errLoop
	}
	if len(via) > f.limit {
		return errLimit
	}
	prev := via[len(via)-1]
	if prev != nil && (redirect.CrossOrigin(prev.URL, req.URL) || redirect.CrossOrigin(via[0].URL, req.URL)) {
		f.stripped = true
	}
	if f.stripped && req.Header != nil {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.Header.Del("Proxy-Authorization")
	}
	return nil
}
