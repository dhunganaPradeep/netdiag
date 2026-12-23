// Package tcp checks that the target accepts a TCP connection.
// It dials every address at once and keeps the connection that finishes first.
// For https, the other connections stay open for the TLS phase.
// A global IPv6 address is not dialed when this host has no route to it.
package tcp
