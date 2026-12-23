package diagnose

import (
	"fmt"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

// Outcome is one checked URL, reduced to what a comparison needs.
type Outcome struct {
	// Host is the target host. It only counts distinct hosts and is never printed.
	Host string
	// Status is PASS, WARN, FAIL, or SKIP when the check was cancelled.
	Status check.Status
	// Code is the primary diagnosis code.
	Code string
}

// Comparison is what several checks from one host say together.
type Comparison struct {
	// Primary is the count sentence.
	Primary string
	// Shared names a cause that every failure has in common. It is often empty.
	Shared string
}

// Compare summarizes outcomes. It is a pure function.
func Compare(outcomes []Outcome) Comparison {
	var failed, warned, unfinished int
	hosts := map[string]struct{}{}
	codes := map[string]struct{}{}
	code := ""
	for _, o := range outcomes {
		switch o.Status {
		case check.StatusPass:
		case check.StatusWarn:
			warned++
		case check.StatusSkip:
			unfinished++
		default:
			failed++
			hosts[o.Host] = struct{}{}
			codes[o.Code] = struct{}{}
			code = o.Code
		}
	}
	total := len(outcomes)
	out := Comparison{Primary: countSentence(total, failed, warned, unfinished)}
	if len(hosts) < 2 || len(codes) != 1 {
		return out
	}
	if failed == total {
		out.Shared = fmt.Sprintf("Every URL failed the same way (%s). A fault that every host shares is often on this machine or its network.", code)
	} else {
		out.Shared = fmt.Sprintf("Every failure has the same code (%s). Look for something those hosts share.", code)
	}
	return out
}

func countSentence(total, failed, warned, unfinished int) string {
	noun := "URLs"
	if total == 1 {
		noun = "URL"
	}
	if failed+warned+unfinished == 0 {
		return fmt.Sprintf("From this host, no fault was detected on %d %s.", total, noun)
	}
	text := fmt.Sprintf("From this host, of %d %s, %d failed and %d warned.", total, noun, failed, warned)
	if unfinished > 0 {
		text += fmt.Sprintf(" The run was interrupted before %d finished.", unfinished)
	}
	return text
}
