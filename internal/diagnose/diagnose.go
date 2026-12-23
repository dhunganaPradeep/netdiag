package diagnose

import (
	"sort"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

const (
	phaseDNS = iota
	phaseTCP
	phaseTLS
	phaseHTTP
)

// Finding is one secondary cause or one observation.
type Finding struct {
	// Code is the stable id.
	Code string
	// Text is the sentence.
	Text string
}

// Diagnosis is the structured cause. Renderers print it and the JSON phase
// emits the same fields.
type Diagnosis struct {
	// Code is the primary cause.
	Code string
	// Primary is the sentence for that cause.
	Primary string
	// NextSteps are what to open next.
	NextSteps []string
	// Secondary lists the other warnings, in phase order.
	Secondary []Finding
	// Observations are slow notes, proxy, and clock skew. They do not change status.
	Observations []Finding
}

type rule struct {
	code  string
	phase int
	fail  bool
	extra bool
	match func(Facts) bool
	text  func(Facts) string
	next  func(Facts) []string
}

type hit struct {
	rule
	text string
	next []string
}

// Diagnose applies the rule table to f.
func Diagnose(f Facts) Diagnosis {
	found := matchAll(f)
	if len(found) == 0 {
		if f.Interrupted {
			return withObs(f, Diagnosis{
				Code:      "run.interrupted",
				Primary:   "From this host, the run was interrupted before a fault was found.",
				NextSteps: []string{"Run the check again."},
			})
		}
		return withObs(f, Diagnosis{
			Code:    "ok",
			Primary: "From this host, no fault was detected over any address that was checked.",
			NextSteps: []string{
				"Run netdiag from the customer's network.",
				"Check the client's proxy, DNS, and TLS configuration.",
				"HTTP ran over one address. A fault in one backend's application can still be intermittent.",
			},
		})
	}
	idx := pickPrimary(found)
	primary := found[idx]
	var secondary []Finding
	for i, item := range found {
		if i == idx {
			continue
		}
		secondary = append(secondary, Finding{Code: item.code, Text: item.text})
	}
	return withObs(f, Diagnosis{
		Code:      primary.code,
		Primary:   primary.text,
		NextSteps: primary.next,
		Secondary: secondary,
	})
}

// Codes returns every diagnosis code, including ok and run.interrupted.
func Codes() []string {
	seen := map[string]struct{}{}
	out := []string{"ok", "run.interrupted"}
	seen["ok"] = struct{}{}
	seen["run.interrupted"] = struct{}{}
	for _, r := range ruleTable {
		if _, ok := seen[r.code]; ok {
			continue
		}
		seen[r.code] = struct{}{}
		out = append(out, r.code)
	}
	sort.Strings(out)
	return out
}

func matchAll(f Facts) []hit {
	var found []hit
	for _, r := range ruleTable {
		if !r.match(f) {
			continue
		}
		found = append(found, hit{
			rule: r,
			text: r.text(f),
			next: r.next(f),
		})
	}
	return found
}

func pickPrimary(found []hit) int {
	for i, item := range found {
		if item.fail {
			return i
		}
	}
	for i, item := range found {
		if item.phase == phaseHTTP && !item.extra {
			return i
		}
	}
	for i, item := range found {
		if item.phase == phaseHTTP {
			return i
		}
	}
	return 0
}

func withObs(f Facts, d Diagnosis) Diagnosis {
	d.Observations = observations(f)
	return d
}

func (f Facts) lookup(phase int) (string, check.Status, bool) {
	switch phase {
	case phaseDNS:
		return f.DNS.Code, f.DNS.Status, f.DNS.Present
	case phaseTCP:
		return f.TCP.Code, f.TCP.Status, f.TCP.Present
	case phaseTLS:
		return f.TLS.Code, f.TLS.Status, f.TLS.Present
	default:
		return f.HTTP.Code, f.HTTP.Status, f.HTTP.Present
	}
}

func caused(f Facts, phase int, code string, fail bool) bool {
	got, status, ok := f.lookup(phase)
	if !ok || got != code {
		return false
	}
	if fail {
		return status == check.StatusFail
	}
	return status == check.StatusWarn
}
