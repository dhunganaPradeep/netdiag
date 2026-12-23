//go:build unix

package tcp

import (
	"errors"
	"syscall"
)

func classifyErrno(err error) (string, bool) {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "", false
	}
	switch errno {
	case syscall.ECONNREFUSED, syscall.ECONNRESET:
		return OutcomeRefused, true
	case syscall.ETIMEDOUT:
		return OutcomeTimeout, true
	case syscall.ENETUNREACH:
		return OutcomeNetworkUnreachable, true
	case syscall.EHOSTUNREACH:
		return OutcomeHostUnreachable, true
	default:
		return OutcomeOther, true
	}
}
