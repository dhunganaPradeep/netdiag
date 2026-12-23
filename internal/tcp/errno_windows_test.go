//go:build windows

package tcp

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func errnoOp(err syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", err)}
}

func refusedErr() error     { return errnoOp(wsaEConnRefused) }
func netUnreachErr() error  { return errnoOp(wsaENetUnreach) }
func hostUnreachErr() error { return errnoOp(wsaEHostUnreach) }

func TestClassifyErrno(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "refused", err: refusedErr(), want: OutcomeRefused},
		{name: "refused invented", err: errnoOp(syscall.ECONNREFUSED), want: OutcomeRefused},
		{name: "timeout", err: errnoOp(wsaETimedout), want: OutcomeTimeout},
		{name: "timeout invented", err: errnoOp(syscall.ETIMEDOUT), want: OutcomeTimeout},
		{name: "network unreachable", err: netUnreachErr(), want: OutcomeNetworkUnreachable},
		{name: "network invented", err: errnoOp(syscall.ENETUNREACH), want: OutcomeNetworkUnreachable},
		{name: "host unreachable", err: hostUnreachErr(), want: OutcomeHostUnreachable},
		{name: "host invented", err: errnoOp(syscall.EHOSTUNREACH), want: OutcomeHostUnreachable},
		{name: "reset", err: errnoOp(wsaEConnReset), want: OutcomeRefused},
		{name: "reset invented", err: errnoOp(syscall.ECONNRESET), want: OutcomeRefused},
		{name: "other", err: errnoOp(syscall.Errno(10013)), want: OutcomeOther},
		{name: "bare refused", err: wsaEConnRefused, want: OutcomeRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := classifyAttempt(tt.err); got != tt.want {
				t.Fatalf("classify %s, want %s", got, tt.want)
			}
		})
	}
}
