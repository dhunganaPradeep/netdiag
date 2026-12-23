package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redact"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

// constructors builds the four phases. Tests replace fields; zero values use the real checks.
// There is no package-level mutable state.
type constructors struct {
	newDNS  func(target.Target, dns.SystemOptions) (*dns.Check, error)
	newTCP  func(target.Target, check.Result, tcp.Dialer) *tcp.Check
	newTLS  func(target.Target, check.Result, *tcp.Check, tlsdiag.Options) *tlsdiag.Check
	newHTTP func(
		target.Target,
		string,
		check.Result,
		*tcp.Check,
		check.Result,
		*tlsdiag.Check,
		httpdiag.Options,
	) *httpdiag.Check
	dial   tcp.Dialer
	route  tcp.RouteProbe
	getenv func(string) string
	notify func(context.Context) (context.Context, context.CancelFunc)
	now    func() time.Time
	stdin  io.Reader
}

func (c constructors) withDefaults() constructors {
	if c.newDNS == nil {
		c.newDNS = dns.NewSystem
	}
	if c.newTCP == nil {
		c.newTCP = tcp.New
	}
	if c.newTLS == nil {
		c.newTLS = tlsdiag.New
	}
	if c.newHTTP == nil {
		c.newHTTP = httpdiag.New
	}
	if c.getenv == nil {
		c.getenv = os.Getenv
	}
	if c.notify == nil {
		c.notify = func(ctx context.Context) (context.Context, context.CancelFunc) {
			return signal.NotifyContext(ctx, os.Interrupt)
		}
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.stdin == nil {
		c.stdin = os.Stdin
	}
	return c
}

// runResult is one finished check, already redacted.
type runResult struct {
	tgt         target.Target
	rep         redact.Report
	diag        diagnose.Diagnosis
	code        int
	interrupted bool
	ipv6Route   bool
}

func execute(parent context.Context, cfg config, stdout, stderr io.Writer, ctor constructors) int {
	if parent == nil {
		parent = context.Background()
	}
	ctor = ctor.withDefaults()
	ctx, stop := ctor.notify(parent)
	defer stop()

	tgt, err := target.Parse(cfg.target)
	if err != nil {
		return rejectArg(stderr, err)
	}
	run, err := ctor.checkOne(ctx, cfg, tgt)
	if err != nil {
		_ = writeLine(stderr, err.Error())
		return ExitFailure
	}
	if cfg.asJSON {
		if !writeJSON(stdout, stderr, run, cfg, ctor.now()) {
			return ExitFailure
		}
		return run.code
	}
	if err := report.Write(stdout, run.rep, run.diag, humanOptions(cfg, stdout)); err != nil {
		return ExitFailure
	}
	return run.code
}

// checkOne runs the pipeline for cfg.target under its own overall timeout.
func (c constructors) checkOne(ctx context.Context, cfg config, tgt target.Target) (runResult, error) {
	ctx, cancel := context.WithTimeout(ctx, nonPositive(cfg.overall))
	defer cancel()
	results, interrupted, ipv6Route, err := c.pipeline(ctx, cfg, tgt)
	if err != nil {
		return runResult{}, err
	}
	return runResult{
		tgt:  tgt,
		diag: diagnose.Diagnose(diagnose.Collect(results)),
		rep: redact.Apply(redact.Input{
			Target:    tgt.Host,
			URL:       cfg.target,
			Insecure:  cfg.insecure,
			ShowQuery: cfg.showQuery,
			Results:   results,
		}),
		code:        exitCode(results, interrupted),
		interrupted: interrupted,
		ipv6Route:   ipv6Route,
	}, nil
}

func humanOptions(cfg config, stdout io.Writer) report.Options {
	noColorValue, noColorSet := os.LookupEnv("NO_COLOR")
	return report.Options{
		Verbose: cfg.verbose,
		Color:   colorEnabled(isTTY(stdout), cfg.noColor, runtime.GOOS, noColorValue, noColorSet),
	}
}

// writeJSON buffers the document so a marshal error leaves stdout empty.
// It reports whether the document was written.
func writeJSON(stdout, stderr io.Writer, run runResult, cfg config, now time.Time) bool {
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, run.rep, run.diag, report.JSONOptions{
		Version:     reportedVersion(),
		Now:         now,
		Pretty:      cfg.pretty,
		ExitCode:    run.code,
		Interrupted: run.interrupted,
		Scheme:      run.tgt.Scheme,
		Port:        run.tgt.Port,
		IPv6Route:   run.ipv6Route,
		Family:      cfg.family,
	}); err != nil {
		_ = writeLine(stderr, err.Error())
		return false
	}
	_, err := stdout.Write(buf.Bytes())
	return err == nil
}

func (c constructors) pipeline(ctx context.Context, cfg config, tgt target.Target) ([]check.Result, bool, bool, error) {
	q := &ipv6Query{probe: c.route}
	q.start(ctx)
	results, interrupted, err := c.runPhases(ctx, cfg, tgt, q.get)
	return results, interrupted, q.get(ctx), err
}

func (c constructors) runPhases(ctx context.Context, cfg config, tgt target.Target, route tcp.RouteProbe) ([]check.Result, bool, error) {
	var tcpC *tcp.Check
	var tlsC *tlsdiag.Check
	var httpC *httpdiag.Check
	defer func() {
		if httpC != nil {
			_ = httpC.Close()
		}
		if tlsC != nil {
			_ = tlsC.Close()
		}
		if tcpC != nil {
			_ = tcpC.Close()
		}
	}()

	dnsC, err := c.newDNS(tgt, dns.SystemOptions{Server: cfg.dnsServer})
	if err != nil {
		return nil, false, err
	}
	if dnsC == nil {
		return nil, false, errors.New("dns check was not constructed")
	}

	results := make([]check.Result, 0, 4)
	interrupted := false
	names := []string{"dns", "tcp", "tls", "http"}
	skipRest := func(index int) {
		for _, name := range names[index:] {
			results = append(results, skipPhase(name, "interrupted"))
		}
		interrupted = true
	}
	runPhase := func(index int, run func(context.Context) check.Result) (check.Result, bool) {
		// A deadline is not an interrupt: the phase runs and fails on its own.
		// A cancellation must not dial the phases that have not started.
		if errors.Is(ctx.Err(), context.Canceled) {
			skipRest(index)
			return check.Result{}, true
		}
		phaseCtx, cancel := context.WithTimeout(ctx, nonPositive(cfg.timeout))
		res := run(phaseCtx)
		cancel()
		if errors.Is(ctx.Err(), context.Canceled) && canceledResult(res) {
			skipRest(index)
			return check.Result{}, true
		}
		results = append(results, res)
		return res, false
	}

	if _, stopped := runPhase(0, dnsC.Run); stopped {
		return results, interrupted, nil
	}
	dnsRes := results[len(results)-1]

	tcpC = c.newTCP(tgt, dnsRes, c.dial)
	if tcpC == nil {
		return nil, false, errors.New("tcp check was not constructed")
	}
	tcpC.SetRoute(route)
	tcpC.SetFamily(cfg.family)
	if tgt.Scheme == target.SchemeHTTPS {
		tcpC.KeepLosers()
	}
	tcpRes, stopped := runPhase(1, tcpC.Run)
	if stopped {
		return results, interrupted, nil
	}

	tlsC = c.newTLS(tgt, tcpRes, tcpC, tlsdiag.Options{
		Insecure: cfg.insecure,
		Roots:    cfg.roots,
	})
	tlsRes, stopped := runPhase(2, tlsC.Run)
	if stopped {
		return results, interrupted, nil
	}

	maxRedirects := cfg.maxRedirects
	httpC = c.newHTTP(tgt, cfg.target, tcpRes, tcpC, tlsRes, tlsC, httpdiag.Options{
		Method:       cfg.method,
		Headers:      cfg.headers,
		MaxRedirects: &maxRedirects,
		NoFollow:     cfg.noFollow,
		Insecure:     cfg.insecure,
		Roots:        cfg.roots,
		Resolver:     dnsC.Resolver(),
		Family:       cfg.family,
		Getenv:       c.getenv,
	})
	if _, stopped = runPhase(3, httpC.Run); stopped {
		return results, interrupted, nil
	}
	return results, interrupted, nil
}

// nonPositive turns a non-positive budget into an already-expired deadline.
// A zero --timeout must not mean "wait forever".
func nonPositive(d time.Duration) time.Duration {
	if d <= 0 {
		return -time.Nanosecond
	}
	return d
}

func canceledResult(res check.Result) bool {
	return res.Status == check.StatusFail && res.Err != nil && errors.Is(res.Err, context.Canceled)
}

func skipPhase(name, reason string) check.Result {
	summary := "skipped: " + reason
	switch name {
	case "dns":
		return check.Result{
			Name:    name,
			Code:    "dns.skipped",
			Status:  check.StatusSkip,
			Summary: summary,
			Details: dns.Details{
				Addresses:  dns.Addresses{V4: []dns.Address{}, V6: []dns.Address{}},
				CNAMEChain: []string{},
				Queries:    []dns.Query{},
				Reason:     reason,
			},
		}
	case "tcp":
		return check.Result{
			Name:    name,
			Code:    "tcp.skipped",
			Status:  check.StatusSkip,
			Summary: summary,
			Details: tcp.Details{Attempts: []tcp.Attempt{}, Reason: reason},
		}
	case "tls":
		return check.Result{
			Name:    name,
			Code:    "tls.skipped",
			Status:  check.StatusSkip,
			Summary: summary,
			Details: tlsdiag.Details{Reason: reason},
		}
	default:
		return check.Result{
			Name:    name,
			Code:    "http.skipped",
			Status:  check.StatusSkip,
			Summary: summary,
			Details: httpdiag.Details{Reason: reason},
		}
	}
}

func colorEnabled(tty, noColorFlag bool, goos, noColorValue string, noColorSet bool) bool {
	if noColorFlag || goos == "windows" {
		return false
	}
	if noColorSet && noColorValue != "" {
		return false
	}
	return tty
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
