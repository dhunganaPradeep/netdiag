// Package app wires the netdiag CLI: flags, subcommands, and exit codes.
package app

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/target"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

// Version is the build version. It defaults to dev and is set at link time
// with -ldflags "-X <module>/internal/app.Version=...". Do not assign it at runtime.
var Version = "dev"

// reportedVersion prefers the linker value. A module install leaves Version
// as dev and records the selected version in the build info instead.
func reportedVersion() string {
	if Version != "dev" {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return Version
	}
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		return Version
	}
	return v
}

const (
	// ExitOK means every executed phase passed.
	ExitOK = 0
	// ExitWarning means at least one phase warned and none failed.
	ExitWarning = 1
	// ExitFailure means at least one phase failed.
	ExitFailure = 2
	// ExitUsage means the invocation was invalid (sysexits EX_USAGE).
	ExitUsage = 64
	// ExitInterrupted means the run was cancelled and no phase failed on its own.
	// 130 is 128 plus SIGINT, the convention shells use for an interrupt.
	ExitInterrupted = 130
)

const usageText = `usage: netdiag <command> [arguments]

Commands:
  check <url>   run connection diagnostics
  check --file path
                run them for every URL in a file
  version       print the build version
  help          print this help

check flags:
  --file path                 check one URL per line; - reads stdin
  --timeout duration          per-phase timeout (default 5s)
  --overall-timeout duration  overall timeout for each URL (default 30s)
  --dns-server ip[:port]      DNS resolver IP (default /etc/resolv.conf)
  --ipv4                      use only IPv4 for TCP, TLS, and HTTP
  --ipv6                      use only IPv6 for TCP, TLS, and HTTP
  --json                      print the JSON report on stdout, one line per URL
  --pretty                    indent the JSON report (requires --json)
  --insecure                  report certificate errors as warnings
  --cacert file               PEM CA file that replaces the system trust store
  --method GET|HEAD           HTTP method (default GET)
  -H, --header Name: value    request header (repeatable)
  --max-redirects n           redirects to follow (default 10)
  --no-follow                 stop at the first response
  -v, --verbose               show certificate chain, hops, and headers
  --no-color                  disable color even on a terminal
  --show-query                print query values (token shapes are still redacted)
`

// config is a parsed check invocation.
type config struct {
	timeout      time.Duration
	overall      time.Duration
	dnsServer    string
	insecure     bool
	noColor      bool
	verbose      bool
	roots        *x509.CertPool
	target       string
	method       string
	headers      []httpdiag.Header
	maxRedirects int
	noFollow     bool
	showQuery    bool
	asJSON       bool
	pretty       bool
	family       string
}

// Run executes the CLI and returns a process exit code.
// A cancelled check still prints the partial report.
func Run(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, constructors{})
}

// RunWithProbe executes the CLI with an IPv6 route probe in place of the UDP connect.
// A nil probe uses the default, which sends no packets. The command line is unchanged.
func RunWithProbe(args []string, stdout, stderr io.Writer, probe tcp.RouteProbe) int {
	return run(args, stdout, stderr, constructors{route: probe})
}

func run(args []string, stdout, stderr io.Writer, ctor constructors) int {
	if len(args) == 0 {
		return finishUsage(stderr)
	}
	switch args[0] {
	case "version", "-v", "--version":
		if len(args) != 1 {
			return finishUsage(stderr)
		}
		if err := writeLine(stdout, "netdiag "+reportedVersion()); err != nil {
			return ExitFailure
		}
		return ExitOK
	case "help", "-h", "--help":
		if len(args) != 1 {
			return finishUsage(stderr)
		}
		if err := writeUsage(stdout); err != nil {
			return ExitFailure
		}
		return ExitOK
	case "check":
		return runCheck(args[1:], stdout, stderr, ctor)
	default:
		if err := writeLine(stderr, fmt.Sprintf("unknown command %q", args[0])); err != nil {
			return ExitFailure
		}
		return finishUsage(stderr)
	}
}

func runCheck(args []string, stdout, stderr io.Writer, ctor constructors) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_ = writeUsage(stderr)
	}
	file := fs.String("file", "", "file with one URL per line")
	timeout := fs.Duration("timeout", 5*time.Second, "time budget for each phase")
	overall := fs.Duration("overall-timeout", 30*time.Second, "time budget for each URL")
	dnsServer := fs.String("dns-server", "", "DNS resolver IP instead of /etc/resolv.conf")
	ipv4 := fs.Bool("ipv4", false, "use only IPv4")
	ipv6 := fs.Bool("ipv6", false, "use only IPv6")
	asJSON := fs.Bool("json", false, "print the JSON report on stdout")
	pretty := fs.Bool("pretty", false, "indent the JSON report")
	insecure := fs.Bool("insecure", false, "report certificate errors as warnings")
	noColor := fs.Bool("no-color", false, "disable color even on a terminal")
	verbose := fs.Bool("verbose", false, "show certificate chain, hops, and headers")
	verboseShort := fs.Bool("v", false, "show certificate chain, hops, and headers")
	cacert := fs.String("cacert", "", "PEM file of CA certificates to trust")
	method := fs.String("method", "GET", "HTTP method, GET or HEAD")
	var headers headerFlag
	fs.Var(&headers, "header", "request header as Name: value")
	fs.Var(&headers, "H", "request header as Name: value")
	maxRedirects := fs.Int("max-redirects", httpdiag.DefaultMaxRedirects, "redirects to follow")
	noFollow := fs.Bool("no-follow", false, "stop at the first response")
	showQuery := fs.Bool("show-query", false, "print query values; token shapes are still redacted")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if *pretty && !*asJSON {
		return rejectArg(stderr, errors.New("--pretty requires --json"))
	}
	if *file != "" {
		if *pretty {
			return rejectArg(stderr, errors.New("--pretty cannot be used with --file, which prints one document per line"))
		}
		if fs.NArg() != 0 {
			return rejectArg(stderr, errors.New("--file and a URL argument cannot be used together"))
		}
	} else if fs.NArg() != 1 || fs.Arg(0) == "" {
		return finishUsage(stderr)
	}
	if headers.err != nil {
		return rejectArg(stderr, headers.err)
	}
	methodName, err := httpdiag.ValidateMethod(*method)
	if err != nil {
		return rejectArg(stderr, err)
	}
	if *maxRedirects < 0 {
		return rejectArg(stderr, errors.New("invalid max-redirects"))
	}
	if err := dns.ValidateServer(*dnsServer); err != nil {
		return rejectArg(stderr, err)
	}
	var roots *x509.CertPool
	if *cacert != "" {
		pool, err := tlsdiag.LoadCAs(*cacert)
		if err != nil {
			return rejectArg(stderr, err)
		}
		roots = pool
	}
	var tgt target.Target
	if *file == "" {
		if tgt, err = target.Parse(fs.Arg(0)); err != nil {
			return rejectArg(stderr, err)
		}
	}
	family, err := onlyFamily(*ipv4, *ipv6, tgt)
	if err != nil {
		return rejectArg(stderr, err)
	}
	cfg := config{
		timeout:      *timeout,
		overall:      *overall,
		dnsServer:    *dnsServer,
		insecure:     *insecure,
		noColor:      *noColor,
		verbose:      *verbose || *verboseShort,
		roots:        roots,
		target:       fs.Arg(0),
		method:       methodName,
		headers:      headers.list,
		maxRedirects: *maxRedirects,
		noFollow:     *noFollow,
		showQuery:    *showQuery,
		asJSON:       *asJSON,
		pretty:       *pretty,
		family:       family,
	}
	if *file == "" {
		return execute(context.Background(), cfg, stdout, stderr, ctor)
	}
	items, err := readList(*file, ctor.withDefaults().stdin, *ipv4, *ipv6)
	if err != nil {
		return rejectArg(stderr, err)
	}
	if len(cfg.headers) > 0 {
		if err := oneOrigin(items); err != nil {
			return rejectArg(stderr, err)
		}
	}
	return executeList(context.Background(), cfg, items, stdout, stderr, ctor)
}

// onlyFamily maps --ipv4 and --ipv6 to a TCP family. Empty means both.
func onlyFamily(ipv4, ipv6 bool, tgt target.Target) (string, error) {
	v4Literal := tgt.IPLiteral && tgt.IP.To4() != nil
	switch {
	case ipv4 && ipv6:
		return "", errors.New("--ipv4 and --ipv6 cannot be used together")
	case ipv4 && tgt.IPLiteral && !v4Literal:
		return "", errors.New("--ipv4 was set and the target is an IPv6 address")
	case ipv6 && v4Literal:
		return "", errors.New("--ipv6 was set and the target is an IPv4 address")
	case ipv4:
		return tcp.FamilyV4, nil
	case ipv6:
		return tcp.FamilyV6, nil
	default:
		return "", nil
	}
}

// headerFlag collects repeatable -H/--header values.
// A bad value is remembered and reported after parse so the flag package
// does not echo the raw header string, which may be a credential.
type headerFlag struct {
	list []httpdiag.Header
	err  error
}

func (h *headerFlag) String() string { return "" }

func (h *headerFlag) Set(raw string) error {
	if h.err != nil {
		return nil
	}
	hdr, err := httpdiag.ParseHeader(raw)
	if err != nil {
		h.err = err
		return nil
	}
	h.list = append(h.list, hdr)
	return nil
}

// CodeFromResults maps phase results to a process exit code.
// SKIP is ignored. Any FAIL returns ExitFailure; else any WARN returns
// ExitWarning; otherwise ExitOK. An unknown status is ExitFailure.
func CodeFromResults(results []check.Result) int {
	sawWarn := false
	for i := range results {
		switch results[i].Status {
		case check.StatusFail:
			return ExitFailure
		case check.StatusWarn:
			sawWarn = true
		case check.StatusPass, check.StatusSkip:
			continue
		default:
			return ExitFailure
		}
	}
	if sawWarn {
		return ExitWarning
	}
	return ExitOK
}

// exitCode applies CodeFromResults, then the interrupt rule.
// A real failure stays exit 2. A cancellation with no failure is 130,
// which outranks a warning.
func exitCode(results []check.Result, interrupted bool) int {
	code := CodeFromResults(results)
	if interrupted && code != ExitFailure {
		return ExitInterrupted
	}
	return code
}

func rejectArg(stderr io.Writer, err error) int {
	if werr := writeLine(stderr, err.Error()); werr != nil {
		return ExitFailure
	}
	return finishUsage(stderr)
}

func finishUsage(w io.Writer) int {
	if err := writeUsage(w); err != nil {
		return ExitFailure
	}
	return ExitUsage
}

func writeUsage(w io.Writer) error {
	if _, err := io.WriteString(w, usageText); err != nil {
		return fmt.Errorf("write usage: %w", err)
	}
	return nil
}

func writeLine(w io.Writer, text string) error {
	if _, err := fmt.Fprintln(w, text); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}
