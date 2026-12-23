//go:build unix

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

func refusedErr() error     { return errnoOp(syscall.ECONNREFUSED) }
func netUnreachErr() error  { return errnoOp(syscall.ENETUNREACH) }
func hostUnreachErr() error { return errnoOp(syscall.EHOSTUNREACH) }

func TestClassifyErrno(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "refused", err: refusedErr(), want: OutcomeRefused},
		{name: "timeout", err: errnoOp(syscall.ETIMEDOUT), want: OutcomeTimeout},
		{name: "network unreachable", err: netUnreachErr(), want: OutcomeNetworkUnreachable},
		{name: "host unreachable", err: hostUnreachErr(), want: OutcomeHostUnreachable},
		{name: "reset", err: errnoOp(syscall.ECONNRESET), want: OutcomeRefused},
		{name: "other", err: errnoOp(syscall.EACCES), want: OutcomeOther},
		{name: "bare refused", err: syscall.ECONNREFUSED, want: OutcomeRefused},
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
