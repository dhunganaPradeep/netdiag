package httpdiag

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

const (
	// DefaultMaxRedirects is the hop limit when MaxRedirects is nil.
	DefaultMaxRedirects = 10
	// DateSkewLimit is how far local time may drift from the Date header before details flag it.
	// It does not change the HTTP status.
	DateSkewLimit = 5 * time.Minute

	maxBodyDrain    = 32 << 10
	maxHeaderValue  = 2048
	maxSummaryExtra = 80
	maxErrText      = 200
)

var errLoop = errors.New("redirect loop")
var errLimit = errors.New("too many redirects")

// DateInfo is the comparison of the local clock to the response Date header.
type DateInfo struct {
	// Date is the parsed header in RFC3339 UTC.
	Date string `json:"date"`
	// Skew is local time minus the Date header.
	// Positive means the local clock is ahead of the server.
	Skew time.Duration `json:"-"`
	// Skewed is set when the absolute skew is greater than DateSkewLimit.
	Skewed bool `json:"skewed"`
}

// Details is the HTTP Result.Details value.
type Details struct {
	// StatusCode is the final response code. Zero when the request did not complete.
	StatusCode int `json:"status_code,omitempty"`
	// TTFB is the final hop's time to first byte.
	TTFB time.Duration `json:"-"`
	// Total is the phase duration, including redirects and the capped body read.
	Total time.Duration `json:"-"`
	// Protocol is HTTP/1.1 or h2.
	Protocol string `json:"protocol,omitempty"`
	// Method is GET or HEAD.
	Method string `json:"method,omitempty"`
	// Hops are the responses, including the first request. URLs are not redacted here.
	Hops []redirect.Hop `json:"hops,omitempty"`
	// Headers are the allowlisted final response headers.
	Headers []Header `json:"headers,omitempty"`
	// Date is the local-clock comparison. Nil when the header is missing or unparseable.
	Date *DateInfo `json:"date,omitempty"`
	// Downgrade is set when an https request was followed by an http URL.
	Downgrade bool `json:"downgrade,omitempty"`
	// InsecureTLS is set when a later hop's certificate failed and --insecure continued.
	InsecureTLS bool `json:"insecure_tls,omitempty"`
	// ProxyNote is set when a proxy environment variable is present.
	// netdiag still connected directly. The variable's value is not copied.
	ProxyNote string `json:"proxy_note,omitempty"`
	// ProxyEnv names the proxy variables that were set. Values are not copied.
	ProxyEnv []string `json:"proxy_env,omitempty"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason,omitempty"`
}

type outcome struct {
	code      int
	proto     string
	header    http.Header
	hops      []redirect.Hop
	downgrade bool
	method    string
	proxy     string
	proxyEnv  []string
	now       time.Time
	transport error
	skipped   string
	haveResp  bool
}

func assemble(o outcome) check.Result {
	if o.skipped != "" {
		return check.Result{
			Name:    "http",
			Code:    "http.skipped",
			Summary: "skipped: " + o.skipped,
			Status:  check.StatusSkip,
			Details: Details{Reason: o.skipped, ProxyNote: o.proxy, ProxyEnv: o.proxyEnv},
		}
	}
	note := insecureTLSNote(o.hops)
	if o.transport != nil {
		// A later hop can have failed verification under --insecure and then
		// the chain can still fail. The failure stays FAIL, and the summary
		// still names the downgrade.
		summary := transportSummary(o.transport)
		if note != "" {
			summary += "; " + clip(note, maxErrText)
		}
		res := check.Result{
			Name:    "http",
			Code:    transportCode(o.transport),
			Summary: summary,
			Status:  check.StatusFail,
			Details: detailsFrom(o, note != ""),
			Err:     scrubErr(o.transport),
		}
		return res
	}
	summary := statusSummary(o.code, o.header, o.downgrade, note)
	return check.Result{
		Name:    "http",
		Code:    statusCode(o.code, o.downgrade, note != "", o.haveResp),
		Summary: summary,
		Status:  statusOf(o.code, o.downgrade, note != ""),
		Details: detailsFrom(o, note != ""),
	}
}

// CodeFor is the stable code for an HTTP status, before transport failures.
func CodeFor(code int, downgrade, insecure, haveResp bool) string {
	return statusCode(code, downgrade, insecure, haveResp)
}

func statusCode(code int, downgrade, insecure, haveResp bool) string {
	if !haveResp {
		return "http.failed"
	}
	switch code {
	case http.StatusUnauthorized:
		return "http.status_401"
	case http.StatusForbidden:
		return "http.status_403"
	case http.StatusNotFound:
		return "http.status_404"
	case http.StatusTooManyRequests:
		return "http.status_429"
	case http.StatusInternalServerError:
		return "http.status_500"
	case http.StatusBadGateway:
		return "http.status_502"
	case http.StatusServiceUnavailable:
		return "http.status_503"
	case http.StatusGatewayTimeout:
		return "http.status_504"
	}
	switch {
	case code >= 300 && code < 400:
		return "http.status_3xx"
	case code >= 400 && code < 500:
		return "http.status_4xx"
	case code >= 500 && code < 600:
		return "http.status_5xx"
	case code >= 200 && code < 300 && downgrade:
		return "http.downgrade"
	case code >= 200 && code < 300 && insecure:
		return "http.insecure"
	case code >= 200 && code < 300:
		return "http.ok"
	default:
		return "http.status_other"
	}
}

// markedError stamps a stable code on a later-hop failure without changing its text.
type markedError struct {
	code string
	err  error
}

func (e *markedError) Error() string {
	if e == nil || e.err == nil {
		return "request failed"
	}
	return e.err.Error()
}

func (e *markedError) Unwrap() error { return e.err }

func transportCode(err error) string {
	var marked *markedError
	if errors.As(err, &marked) && marked.code != "" {
		return marked.code
	}
	err = rootErr(err)
	switch {
	case err == nil:
		return "http.failed"
	case errors.Is(err, errLoop):
		return "http.redirect_loop"
	case errors.Is(err, errLimit):
		return "http.hop_limit"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "http.timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "http.timeout"
	}
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return "http.refused"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.ECONNREFUSED || errno == syscall.Errno(10061)) {
		return "http.refused"
	}
	return "http.failed"
}

// insecureTLSNote joins hop notes that mean --insecure hid a verification failure.
// An expiry or legacy-protocol note does not count: only a verification failure does.
func insecureTLSNote(hops []redirect.Hop) string {
	seen := make(map[string]struct{})
	var parts []string
	for _, h := range hops {
		note := strings.TrimSpace(h.TLSNote)
		if !strings.HasPrefix(note, tlsdiag.InsecureSummaryPrefix) {
			continue
		}
		if _, ok := seen[note]; ok {
			continue
		}
		seen[note] = struct{}{}
		parts = append(parts, note)
	}
	return strings.Join(parts, "; ")
}

func detailsFrom(o outcome, insecure bool) Details {
	d := Details{
		Protocol:    o.proto,
		Method:      o.method,
		Hops:        o.hops,
		Headers:     selectHeaders(o.header),
		Date:        dateInfo(o.header, o.now),
		Downgrade:   o.downgrade,
		InsecureTLS: insecure,
		ProxyNote:   o.proxy,
		ProxyEnv:    o.proxyEnv,
	}
	if len(d.Hops) == 0 {
		d.Hops = nil
	}
	if o.haveResp {
		d.StatusCode = o.code
		if n := len(o.hops); n > 0 {
			d.TTFB = o.hops[n-1].TTFB
		}
	}
	return d
}

func statusOf(code int, downgrade, insecureTLS bool) check.Status {
	if code >= 200 && code < 300 && !downgrade && !insecureTLS {
		return check.StatusPass
	}
	return check.StatusWarn
}

func statusSummary(code int, h http.Header, downgrade bool, insecureNote string) string {
	text := http.StatusText(code)
	if text == "" {
		text = "response"
	}
	parts := []string{fmt.Sprintf("%d %s", code, text)}
	if downgrade {
		parts = append(parts, "redirected from https to http")
	}
	if insecureNote != "" {
		parts = append(parts, clip(insecureNote, maxErrText))
	}
	if code == http.StatusTooManyRequests || code >= 500 {
		if v := clip(h.Get("Retry-After"), maxSummaryExtra); v != "" {
			parts = append(parts, "retry-after: "+v)
		}
		if v := clip(h.Get("Server"), maxSummaryExtra); v != "" {
			parts = append(parts, "server: "+v)
		}
		if v := clip(h.Get("Via"), maxSummaryExtra); v != "" {
			parts = append(parts, "via: "+v)
		}
	}
	return strings.Join(parts, "; ")
}

func transportSummary(err error) string {
	err = rootErr(err)
	switch {
	case err == nil:
		return "request failed"
	case errors.Is(err, errLoop):
		return "redirect loop"
	case errors.Is(err, errLimit):
		return "too many redirects"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "request timed out"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "request timed out"
	}
	msg := err.Error()
	if strings.Contains(strings.ToLower(msg), "connection refused") {
		return "connection refused"
	}
	if strings.Contains(msg, "://") || strings.Contains(msg, "\n") {
		return "request failed"
	}
	return clip(msg, maxErrText)
}

func rootErr(err error) error {
	for err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Err != nil {
			err = ue.Err
			continue
		}
		return err
	}
	return nil
}

func scrubErr(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		inner := scrubErr(ue.Err)
		if ue.Op == "" {
			return inner
		}
		return fmt.Errorf("%s: %w", ue.Op, inner)
	}
	return err
}

func selectHeaders(h http.Header) []Header {
	if len(h) == 0 {
		return nil
	}
	var out []Header
	for _, name := range allowHeaders {
		key := http.CanonicalHeaderKey(name)
		vals := h.Values(key)
		if len(vals) == 0 {
			continue
		}
		joined := clip(strings.Join(vals, ", "), maxHeaderValue)
		if joined == "" {
			continue
		}
		out = append(out, Header{Name: key, Value: joined})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dateInfo(h http.Header, now time.Time) *DateInfo {
	if h == nil {
		return nil
	}
	raw := h.Get("Date")
	if raw == "" {
		return nil
	}
	parsed, err := http.ParseTime(raw)
	if err != nil {
		return nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	skew := now.Sub(parsed)
	abs := skew
	if abs < 0 {
		abs = -abs
	}
	return &DateInfo{
		Date:   parsed.UTC().Format(time.RFC3339),
		Skew:   skew,
		Skewed: abs > DateSkewLimit,
	}
}

func proxyVars(getenv func(string) string) []string {
	if getenv == nil {
		getenv = os.Getenv
	}
	var set []string
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
		if strings.TrimSpace(getenv(key)) != "" || strings.TrimSpace(getenv(strings.ToLower(key))) != "" {
			set = append(set, key)
		}
	}
	return set
}

func proxyNoteFrom(set []string) string {
	switch len(set) {
	case 0:
		return ""
	case 1:
		return "netdiag connected directly; " + set[0] + " is set and was not used"
	default:
		return "netdiag connected directly; " + joinList(set) + " are set and were not used"
	}
}

func joinList(parts []string) string {
	if len(parts) == 2 {
		return parts[0] + " and " + parts[1]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + ", and " + parts[len(parts)-1]
}

func withDuration(summary string, d time.Duration) string {
	if summary == "" || strings.HasPrefix(summary, "skipped:") {
		return summary
	}
	return fmt.Sprintf("%s (%dms)", summary, nonNegMS(d))
}

func nonNegMS(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Milliseconds()
}

func nonNeg(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d
}

func clip(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", ""))
	if n <= 0 || s == "" {
		return ""
	}
	if len(s) <= n {
		return s
	}
	end := 0
	for i := range s {
		if i > n {
			break
		}
		end = i
	}
	if end == 0 {
		return ""
	}
	return s[:end]
}

var allowHeaders = []string{
	"Content-Type",
	"Content-Length",
	"Server",
	"Via",
	"Retry-After",
	"Location",
	"Cache-Control",
	"Strict-Transport-Security",
	"Date",
	"Request-Id",
	"X-Request-Id",
	"X-Correlation-Id",
	"X-Trace-Id",
	"X-Amzn-RequestId",
	"X-Amzn-Trace-Id",
	"CF-Ray",
	"Traceparent",
}
