// Package redact is the only constructor for a report that renderers may print.
// Apply walks structured fields and free-text strings, including error text.
// The human and JSON renderers both take the Report it returns.
package redact
