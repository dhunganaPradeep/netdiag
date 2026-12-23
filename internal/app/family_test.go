package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestFamilyFlagUsage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--ipv4", "--ipv6", "https://example.com"}, "cannot be used together"},
		{[]string{"--ipv4", "https://[2001:db8::1]/"}, "the target is an IPv6 address"},
		{[]string{"--ipv6", "https://192.0.2.1/"}, "the target is an IPv4 address"},
	}
	for _, tt := range tests {
		var stdout, stderr bytes.Buffer
		code := Run(append([]string{"check"}, tt.args...), &stdout, &stderr)
		if code != ExitUsage || stdout.Len() != 0 || !strings.Contains(stderr.String(), tt.want) {
			t.Errorf("%v: exit %d stderr %q", tt.args, code, stderr.String())
		}
	}
}
