// Package diagnose maps phase results to a cause and a next step.
// Diagnose is a pure function of Facts. It does not read the clock, the
// network, or the environment, and Facts carries no URL, header, or error text.
package diagnose
