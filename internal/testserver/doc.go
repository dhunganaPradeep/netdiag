// Package testserver runs the fault scenarios used by the end-to-end tests and the demo.
// The standalone process is internal/testserver/cmd/netdiag-faults. It is not linked into netdiag.
// Keys and the CA are generated at runtime and are not committed.
// DNS answers with the bind address unless AdvertiseIP is set.
package testserver
