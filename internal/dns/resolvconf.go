package dns

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

const (
	defaultResolvConf = "/etc/resolv.conf"
	maxNameservers    = 3
	defaultDNSPort    = "53"
)

// ParseServer normalizes a DNS server address to host:port.
// The host must be an IP. A missing port becomes 53.
// An IPv6 address with a non-default port must use brackets.
func ParseServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty dns server")
	}
	host, port, err := splitServer(s)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("invalid dns server %q: want an IP address", s)
	}
	if port == "" {
		port = defaultDNSPort
	}
	if !validDNSPort(port) {
		return "", fmt.Errorf("invalid dns server %q: bad port", s)
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// ValidateServer accepts an empty string (use resolv.conf) or one ParseServer address.
func ValidateServer(s string) error {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	_, err := ParseServer(s)
	return err
}

func splitServer(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") {
		if strings.Contains(s, "]:") {
			host, port, err := net.SplitHostPort(s)
			if err != nil {
				return "", "", fmt.Errorf("invalid dns server %q", s)
			}
			return host, port, nil
		}
		if strings.HasSuffix(s, "]") {
			return s[1 : len(s)-1], "", nil
		}
		return "", "", fmt.Errorf("invalid dns server %q", s)
	}
	if strings.Count(s, ":") == 1 {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			return "", "", fmt.Errorf("invalid dns server %q", s)
		}
		return host, port, nil
	}
	if strings.Count(s, ":") > 1 {
		return s, "", nil
	}
	return s, "", nil
}

func validDNSPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func defaultServers() []string {
	return []string{"127.0.0.1:53", "[::1]:53"}
}

func readResolvServers(path string) ([]string, error) {
	// Path is the resolv.conf location (default /etc/resolv.conf), not an upload.
	b, err := os.ReadFile(path) //nolint:gosec // G304 configured resolver file
	if err != nil {
		return nil, fmt.Errorf("read resolv.conf: %w", err)
	}
	return parseResolv(string(b)), nil
}

func parseResolv(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := ParseServer(fields[1])
		if err != nil || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
		if len(out) == maxNameservers {
			break
		}
	}
	return out
}
