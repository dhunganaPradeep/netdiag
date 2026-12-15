package redact

import (
	"errors"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

// Placeholder is the replacement for a removed secret.
const Placeholder = "REDACTED"

// Input is an unredacted diagnostic report.
// Renderers do not accept it. Apply returns the value they can print.
type Input struct {
	// Target is the host shown on the first line, without userinfo or a query.
	Target string
	// URL is the raw check URL, including userinfo and the query.
	URL string
	// Insecure reports that --insecure was set. The flag is not a secret.
	Insecure bool
	// ShowQuery keeps query values. Token shapes are still scrubbed.
	// The report prints a banner when this is set.
	ShowQuery bool
	// Results are the phase rows, still carrying secrets in details and errors.
	Results []check.Result
}

// Report is a diagnostic report after secret redaction.
// The fields are unexported so another package cannot build one.
// Apply is the only constructor.
type Report struct {
	target    string
	url       string
	insecure  bool
	showQuery bool
	results   []check.Result
}

// Apply redacts in and returns the only value a renderer accepts.
// It copies results. The caller may keep using in.
func Apply(in Input) Report {
	return Report{
		target:    redactText(in.Target, in.ShowQuery),
		url:       redactURL(in.URL, in.ShowQuery),
		insecure:  in.Insecure,
		showQuery: in.ShowQuery,
		results:   redactResults(in.Results, in.ShowQuery),
	}
}

// Target returns the redacted host.
func (r Report) Target() string { return r.target }

// URL returns the redacted check URL.
func (r Report) URL() string { return r.url }

// Insecure reports that --insecure was set.
func (r Report) Insecure() bool { return r.insecure }

// ShowQuery reports that query values were kept and the banner must be printed.
func (r Report) ShowQuery() bool { return r.showQuery }

// Results returns a copy of the redacted phase rows.
func (r Report) Results() []check.Result {
	out := make([]check.Result, len(r.results))
	copy(out, r.results)
	return out
}

func redactResults(in []check.Result, show bool) []check.Result {
	if in == nil {
		return nil
	}
	out := make([]check.Result, len(in))
	for i, res := range in {
		next := check.Result{
			Name:     res.Name,
			Code:     res.Code,
			Summary:  redactText(res.Summary, show),
			Status:   res.Status,
			Duration: res.Duration,
			Details:  redactDetails(res.Details, show),
		}
		if res.Err != nil {
			next.Err = errors.New(redactText(res.Err.Error(), show))
		}
		out[i] = next
	}
	return out
}
