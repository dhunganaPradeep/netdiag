//go:build !unix && !windows

package tcp

func classifyErrno(error) (string, bool) { return "", false }
