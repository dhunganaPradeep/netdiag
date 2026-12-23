package report

import (
	"io"
	"strings"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/redact"
)

// WriteListHeader starts the human output for a file of URLs.
func WriteListHeader(w io.Writer, insecure, showQuery bool) error {
	lw := &lineWriter{w: w}
	lw.f("NETDIAG - URL List\n")
	if insecure {
		lw.f("%s\n", insecureBanner)
	}
	if showQuery {
		lw.f("%s\n", showQueryBanner)
	}
	return lw.err
}

// WriteListItem prints one URL of a list. A URL that passed is one line.
// Any other URL adds its diagnosis. Verbose prints the full report instead.
// rep is already redacted.
func WriteListItem(w io.Writer, rep redact.Report, diag diagnose.Diagnosis, status check.Status, opts Options) error {
	lw := &lineWriter{w: w}
	if opts.Verbose {
		lw.f("\n")
		if lw.err != nil {
			return lw.err
		}
		return Write(w, rep, diag, opts)
	}
	token := "[" + string(status) + "]"
	if opts.Color {
		token = paint(status, token)
	}
	lw.f("%s %s\n", token, clean(rep.URL()))
	if status != check.StatusPass {
		lw.f("       %s: %s\n", clean(diag.Code), clean(strings.TrimPrefix(diag.Primary, "From this host, ")))
	}
	return lw.err
}

// WriteComparison ends the human output for a file of URLs.
func WriteComparison(w io.Writer, cmp diagnose.Comparison, opts Options) error {
	lw := &lineWriter{w: w}
	if opts.Verbose {
		lw.f("\n")
	}
	lw.f("%s\n", clean(cmp.Primary))
	if cmp.Shared != "" {
		lw.f("%s\n", clean(cmp.Shared))
	}
	return lw.err
}
