// Package tcp checks that the target accepts a TCP connection.
// It races the first address of each family and keeps the winning connection.
// A global IPv6 address is not dialed when this host has no route to it.
package tcp
