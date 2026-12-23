//go:build windows

package tcp

import (
	"errors"
	"syscall"
)

// Winsock codes returned by a real ws2_32 dial. The invented
// syscall.ECONNREFUSED constants are a different numeric range.
const (
	wsaENetUnreach  syscall.Errno = 10051
	wsaEConnReset   syscall.Errno = 10054
	wsaETimedout    syscall.Errno = 10060
	wsaEConnRefused syscall.Errno = 10061
	wsaEHostUnreach syscall.Errno = 10065
)

func classifyErrno(err error) (string, bool) {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "", false
	}
	switch errno {
	case syscall.ECONNREFUSED, wsaEConnRefused, syscall.ECONNRESET, wsaEConnReset:
		return OutcomeRefused, true
	case syscall.ETIMEDOUT, wsaETimedout:
		return OutcomeTimeout, true
	case syscall.ENETUNREACH, wsaENetUnreach:
		return OutcomeNetworkUnreachable, true
	case syscall.EHOSTUNREACH, wsaEHostUnreach:
		return OutcomeHostUnreachable, true
	default:
		return OutcomeOther, true
	}
}
