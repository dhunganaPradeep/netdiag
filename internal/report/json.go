package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/redact"
)

const (
	// SchemaVersion is the JSON document version. Additive fields keep it.
	SchemaVersion = 1
	// ToolName is tool.name.
	ToolName = "netdiag"
)

// PhaseDetail is the details object for one phase.
// The concrete types are DNSDetails, TCPDetails, TLSDetails, and HTTPDetails.
// A map cannot implement it.
type PhaseDetail interface {
	phaseDetail()
}

// JSONOptions is run metadata that is not phase data.
// Host and URL come from the redacted report. Scheme and port come from the
// parsed target, which does not store userinfo or a query.
type JSONOptions struct {
	// Version is tool.version. An empty string is written as dev.
	Version string
	// Now is the clock for generated_at. The zero time uses time.Now.
	Now time.Time
	// Pretty indents the document with two spaces. The default is one line.
	Pretty bool
	// ExitCode is the process exit code for this run.
	ExitCode int
	// Interrupted reports that the run was cancelled.
	Interrupted bool
	// Scheme is http or https.
	Scheme string
	// Port is the target port, including the scheme default.
	Port string
	// IPv6Route reports that this host has a route to global IPv6.
	IPv6Route bool
	// Family is v4 or v6 when --ipv4 or --ipv6 was set.
	Family string
}

// Document is one JSON report.
// Consumers must ignore unknown fields. schema_version stays 1 when a field is added.
type Document struct {
	// SchemaVersion is 1.
	SchemaVersion int `json:"schema_version"`
	// Tool names the program and the build.
	Tool Tool `json:"tool"`
	// GeneratedAt is RFC 3339 UTC.
	GeneratedAt string `json:"generated_at"`
	// Target is the redacted URL plus scheme, host, and port.
	Target Target `json:"target"`
	// Host describes the machine that ran the check.
	Host Host `json:"host"`
	// Options are the flags that change how to read the document.
	Options OutputOptions `json:"options"`
	// ExitCode is this URL's exit code. With --file the process exits with the worst one.
	ExitCode int `json:"exit_code"`
	// Status is PASS, WARN, FAIL, or INCOMPLETE. SKIP does not move it.
	// INCOMPLETE means the run was cancelled and no phase failed.
	Status string `json:"status"`
	// Interrupted is true when the run was cancelled.
	Interrupted bool `json:"interrupted"`
	// Phases are dns, tcp, tls, and http, in that order, including SKIP.
	Phases []Phase `json:"phases"`
	// Diagnosis is the structured cause.
	Diagnosis Diagnosis `json:"diagnosis"`
}

// Tool is the program that wrote the document.
type Tool struct {
	// Name is netdiag.
	Name string `json:"name"`
	// Version is the linker-injected build version.
	Version string `json:"version"`
}

// Host is a fact about the machine that ran the check.
type Host struct {
	// IPv6Route reports that a UDP connect found a route to global IPv6.
	// The connect sends no packets.
	IPv6Route bool `json:"ipv6_route"`
}

// Target is the check target after redaction.
type Target struct {
	// URL is the redacted check URL.
	URL string `json:"url"`
	// Scheme is http or https.
	Scheme string `json:"scheme"`
	// Host is the redacted host, without userinfo.
	Host string `json:"host"`
	// Port is the explicit port, or 443 for https and 80 for http.
	Port string `json:"port"`
}

// OutputOptions are values a script can branch on.
// They are always present, including when false or empty.
type OutputOptions struct {
	// Insecure reports that --insecure was set.
	Insecure bool `json:"insecure"`
	// ShowQuery reports that query values were kept. Token shapes are still removed.
	ShowQuery bool `json:"show_query"`
	// DNSDegraded reports that the system resolver hid RCODE, TTL, or the CNAME chain.
	DNSDegraded bool `json:"dns_degraded"`
	// Family is v4 or v6 when --ipv4 or --ipv6 was set, and empty otherwise.
	Family string `json:"family"`
}

// Phase is one diagnostic row.
type Phase struct {
	// Name is dns, tcp, tls, or http.
	Name string `json:"name"`
	// Code is the stable dotted outcome.
	Code string `json:"code"`
	// Status is PASS, WARN, FAIL, or SKIP.
	Status string `json:"status"`
	// Summary is the one-line description.
	Summary string `json:"summary"`
	// DurationUS is how long the phase took, in integer microseconds.
	DurationUS int64 `json:"duration_us"`
	// Details is the typed per-phase object. It is never a map.
	Details PhaseDetail `json:"details"`
}

// Diagnosis is the structured cause.
type Diagnosis struct {
	// Code is the primary cause id.
	Code string `json:"code"`
	// Primary is the sentence for that cause.
	Primary string `json:"primary"`
	// NextSteps are what to open next.
	NextSteps []string `json:"next_steps"`
	// Secondary lists the other warnings, in phase order.
	Secondary []Finding `json:"secondary"`
	// Observations are slow notes, proxy, and clock skew.
	Observations []Finding `json:"observations"`
}

// Finding is one secondary cause or one observation.
type Finding struct {
	// Code is the stable id.
	Code string `json:"code"`
	// Text is the sentence.
	Text string `json:"text"`
}

// WriteJSON writes one JSON document to w.
// rep is already redacted. diag is built from typed facts.
// Strings are sanitized the same way as the human renderer.
// The document is buffered, then written with a trailing newline.
func WriteJSON(w io.Writer, rep redact.Report, diag diagnose.Diagnosis, opts JSONOptions) error {
	doc := buildDocument(rep, diag, opts)
	var data []byte
	var err error
	if opts.Pretty {
		data, err = json.MarshalIndent(doc, "", "  ")
	} else {
		data, err = json.Marshal(doc)
	}
	if err != nil {
		return fmt.Errorf("marshal json: %w", err)
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write json: %w", err)
	}
	return nil
}

func buildDocument(rep redact.Report, diag diagnose.Diagnosis, opts JSONOptions) Document {
	results := rep.Results()
	version := clean(opts.Version)
	if version == "" {
		version = "dev"
	}
	return Document{
		SchemaVersion: SchemaVersion,
		Tool:          Tool{Name: ToolName, Version: version},
		GeneratedAt:   generatedAt(opts.Now),
		Target: Target{
			URL:    clean(rep.URL()),
			Scheme: clean(opts.Scheme),
			Host:   clean(rep.Target()),
			Port:   clean(opts.Port),
		},
		Host: Host{IPv6Route: opts.IPv6Route},
		Options: OutputOptions{
			Insecure:    rep.Insecure(),
			ShowQuery:   rep.ShowQuery(),
			DNSDegraded: dnsDegraded(results),
			Family:      clean(opts.Family),
		},
		ExitCode:    opts.ExitCode,
		Status:      overallStatus(results, opts.Interrupted),
		Interrupted: opts.Interrupted,
		Phases:      buildPhases(results),
		Diagnosis:   diagnosisFrom(diag),
	}
}

// durationUS is a non-negative integer microsecond count, truncated toward zero.
func durationUS(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Microseconds()
}

func generatedAt(now time.Time) string {
	if now.IsZero() {
		now = time.Now()
	}
	return now.UTC().Format(time.RFC3339)
}

// StatusIncomplete is the document status when the run was cancelled and no phase failed.
const StatusIncomplete = "INCOMPLETE"

func overallStatus(results []check.Result, interrupted bool) string {
	sawWarn := false
	for _, res := range results {
		switch res.Status {
		case check.StatusFail:
			return string(check.StatusFail)
		case check.StatusWarn:
			sawWarn = true
		}
	}
	if interrupted {
		return StatusIncomplete
	}
	if sawWarn {
		return string(check.StatusWarn)
	}
	return string(check.StatusPass)
}

func dnsDegraded(results []check.Result) bool {
	for _, res := range results {
		if res.Name != "dns" {
			continue
		}
		if d, ok := dnsDetailsOf(res.Details); ok {
			return d.Degraded
		}
	}
	return false
}

func buildPhases(results []check.Result) []Phase {
	byName := make(map[string]check.Result, len(results))
	for _, res := range results {
		if _, ok := byName[res.Name]; ok {
			continue
		}
		byName[res.Name] = res
	}
	names := []string{"dns", "tcp", "tls", "http"}
	out := make([]Phase, 0, len(names))
	for _, name := range names {
		res, ok := byName[name]
		if !ok {
			res = check.Result{
				Name:    name,
				Code:    name + ".skipped",
				Status:  check.StatusSkip,
				Summary: "skipped",
			}
		}
		out = append(out, phaseFrom(res))
	}
	return out
}

func phaseFrom(res check.Result) Phase {
	return Phase{
		Name:       clean(res.Name),
		Code:       clean(res.Code),
		Status:     clean(string(res.Status)),
		Summary:    clean(res.Summary),
		DurationUS: micros(res.Duration),
		Details:    detailFor(res),
	}
}

func diagnosisFrom(d diagnose.Diagnosis) Diagnosis {
	return Diagnosis{
		Code:         clean(d.Code),
		Primary:      clean(d.Primary),
		NextSteps:    cleanList(d.NextSteps),
		Secondary:    findingsFrom(d.Secondary),
		Observations: findingsFrom(d.Observations),
	}
}

func findingsFrom(in []diagnose.Finding) []Finding {
	out := make([]Finding, 0, len(in))
	for _, item := range in {
		out = append(out, Finding{Code: clean(item.Code), Text: clean(item.Text)})
	}
	return out
}

func micros(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return d.Microseconds()
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, clean(s))
	}
	return out
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return clean(err.Error())
}

// UnmarshalJSON decodes one phase and checks details against the typed struct.
// Unknown fields fail. Details are not a free-form map.
func (p *Phase) UnmarshalJSON(data []byte) error {
	var aux struct {
		Name       string          `json:"name"`
		Code       string          `json:"code"`
		Status     string          `json:"status"`
		Summary    string          `json:"summary"`
		DurationUS int64           `json:"duration_us"`
		Details    json.RawMessage `json:"details"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return fmt.Errorf("phase: %w", err)
	}
	detail, err := decodeDetail(aux.Name, aux.Details)
	if err != nil {
		return err
	}
	p.Name = aux.Name
	p.Code = aux.Code
	p.Status = aux.Status
	p.Summary = aux.Summary
	p.DurationUS = aux.DurationUS
	p.Details = detail
	return nil
}

func decodeDetail(name string, raw json.RawMessage) (PhaseDetail, error) {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, fmt.Errorf("phase %s: missing details", name)
	}
	switch name {
	case "dns":
		var d DNSDetails
		if err := decodeStrict(raw, &d); err != nil {
			return nil, fmt.Errorf("phase dns details: %w", err)
		}
		return d, nil
	case "tcp":
		var d TCPDetails
		if err := decodeStrict(raw, &d); err != nil {
			return nil, fmt.Errorf("phase tcp details: %w", err)
		}
		return d, nil
	case "tls":
		var d TLSDetails
		if err := decodeStrict(raw, &d); err != nil {
			return nil, fmt.Errorf("phase tls details: %w", err)
		}
		return d, nil
	case "http":
		var d HTTPDetails
		if err := decodeStrict(raw, &d); err != nil {
			return nil, fmt.Errorf("phase http details: %w", err)
		}
		return d, nil
	default:
		return nil, fmt.Errorf("phase %s: unknown name", name)
	}
}

func decodeStrict(raw json.RawMessage, dest any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("extra json")
	}
	return nil
}
