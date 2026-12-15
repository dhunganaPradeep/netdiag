package tcp

import (
	"context"
	"errors"
	"net"
)

func isContextErr(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// classifyAttempt maps a dial error to an outcome. A nil error is connected.
func classifyAttempt(err error) string {
	if err == nil {
		return OutcomeConnected
	}
	if isContextErr(err) {
		return OutcomeTimeout
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return OutcomeTimeout
	}
	if outcome, ok := classifyErrno(err); ok {
		return outcome
	}
	return OutcomeOther
}
