package report

import (
	"fmt"
	"io"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/redact"
)

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorDim    = "\033[2m"

	insecureBanner  = "WARNING: --insecure is set; certificate verification failures are reported as warnings"
	showQueryBanner = "WARNING: --show-query is set; query values are printed and may contain secrets"
)

// Options selects the human report layout.
type Options struct {
	// Verbose adds the certificate chain, hop list, and recorded headers.
	Verbose bool
	// Color paints the status token. The caller decides whether color is allowed.
	Color bool
}

// Write prints rep and diag to w.
// rep is already redacted. diag is built from typed facts and is sanitized here.
func Write(w io.Writer, rep redact.Report, diag diagnose.Diagnosis, opts Options) error {
	lw := &lineWriter{w: w}
	lw.f("NETDIAG - Diagnostic Report\n")
	lw.f("Target: %s\n", clean(rep.Target()))
	if opts.Verbose && rep.URL() != "" {
		lw.f("URL: %s\n", clean(rep.URL()))
	}
	if rep.Insecure() {
		lw.f("%s\n", insecureBanner)
	}
	if rep.ShowQuery() {
		lw.f("%s\n", showQueryBanner)
	}
	for _, res := range rep.Results() {
		writeRow(lw, res, opts)
	}
	writeDiagnosis(lw, diag)
	return lw.err
}

func writeDiagnosis(lw *lineWriter, diag diagnose.Diagnosis) {
	if diag.Primary == "" && diag.Code == "" {
		return
	}
	lw.f("%s\n", clean(diag.Primary))
	for _, step := range diag.NextSteps {
		lw.f("Next: %s\n", clean(step))
	}
	if len(diag.Secondary) > 0 {
		lw.f("Also noteworthy:\n")
		for _, item := range diag.Secondary {
			lw.f("- %s\n", clean(item.Text))
		}
	}
	if len(diag.Observations) > 0 {
		lw.f("Observations:\n")
		for _, item := range diag.Observations {
			lw.f("- %s\n", clean(item.Text))
		}
	}
}

func writeRow(lw *lineWriter, res check.Result, opts Options) {
	token := "[" + string(res.Status) + "]"
	if opts.Color {
		token = paint(res.Status, token)
	}
	lw.f("%s %-16s  %s\n", token, label(res.Name), clean(res.Summary))
	if opts.Verbose {
		writeDetails(lw, res)
	}
}

func label(name string) string {
	switch name {
	case "dns":
		return "DNS Resolution"
	case "tcp":
		return "TCP Connectivity"
	case "tls":
		return "TLS Handshake"
	case "http":
		return "HTTP Response"
	default:
		return name
	}
}

func paint(status check.Status, text string) string {
	var color string
	switch status {
	case check.StatusPass:
		color = colorGreen
	case check.StatusWarn:
		color = colorYellow
	case check.StatusFail:
		color = colorRed
	case check.StatusSkip:
		color = colorDim
	default:
		return text
	}
	return color + text + colorReset
}

type lineWriter struct {
	w   io.Writer
	err error
}

func (l *lineWriter) f(format string, args ...any) {
	if l.err != nil {
		return
	}
	if _, err := fmt.Fprintf(l.w, format, args...); err != nil {
		l.err = fmt.Errorf("write report: %w", err)
	}
}
