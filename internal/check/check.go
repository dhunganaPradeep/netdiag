// Package check defines the diagnostic Check interface and result model.
package check

import (
	"context"
	"time"
)

// Status is the outcome of one diagnostic phase.
type Status string

const (
	// StatusPass means the phase succeeded and looks healthy.
	StatusPass Status = "PASS"
	// StatusWarn means the phase finished, but a person should look at it.
	StatusWarn Status = "WARN"
	// StatusFail means the phase failed.
	StatusFail Status = "FAIL"
	// StatusSkip means the phase did not run because an earlier phase failed.
	StatusSkip Status = "SKIP"
)

// Result is the outcome of a single diagnostic phase.
// Renderers must redact Result before writing it.
type Result struct {
	// Name is the stable phase id: dns, tcp, tls, or http.
	Name string
	// Code is the stable dotted outcome, such as dns.nxdomain or http.status_503.
	// Diagnosis matches Code. Summary is display text.
	Code string
	// Summary is one line a support engineer can read.
	Summary string
	// Status is PASS, WARN, FAIL, or SKIP.
	Status Status
	// Details is phase-specific data for renderers. It must be JSON-serializable.
	Details any
	// Duration is how long the phase took.
	Duration time.Duration
	// Err is the underlying phase error. WARN may leave it nil; SKIP leaves it nil.
	Err error
}

// Check is one ordered diagnostic phase.
type Check interface {
	// Name returns the stable phase id (dns, tcp, tls, or http).
	Name() string
	// Run executes the phase. A failure is reported on Result, not as a Go error.
	Run(ctx context.Context) Result
}
