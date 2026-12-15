// Package target parses a check URL into a host, port, and address form.
package target

import (
	"net"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

const (
	// SchemeHTTP is the only non-TLS scheme the pipeline accepts.
	SchemeHTTP = "http"
	// SchemeHTTPS is the TLS scheme the pipeline accepts.
	SchemeHTTPS = "https"
	// PortHTTP is the default port for SchemeHTTP.
	PortHTTP = "80"
	// PortHTTPS is the default port for SchemeHTTPS.
	PortHTTPS = "443"
)

// ParseError is a target the pipeline cannot check. The CLI maps it to exit 64.
// The text does not include the raw URL.
type ParseError struct {
	// Reason is a short explanation without userinfo or a query string.
	Reason string
}

// Error returns the parse failure.
func (e *ParseError) Error() string {
	return "parse target: " + e.Reason
}

// Target is a parsed check URL. It does not store userinfo, the path, or the query.
type Target struct {
	// Scheme is http or https.
	Scheme string
	// Host is the host as written, without brackets, a zone, or a trailing dot.
	Host string
	// ASCIIHost is the name DNS queries. It is empty when IPLiteral is set.
	ASCIIHost string
	// Port is the explicit port, or 443 for https and 80 for http.
	Port string
	// IP is set when the host is an address literal.
	IP net.IP
	// IPLiteral reports that DNS must not look this host up.
	IPLiteral bool
	// Zone is the IPv6 zone identifier, without the percent sign.
	Zone string
}

// Parse splits raw into a Target. raw may contain userinfo and a query;
// those are discarded and never copied into the error.
func Parse(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, &ParseError{Reason: "missing URL"}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, &ParseError{Reason: "invalid URL"}
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case SchemeHTTP, SchemeHTTPS:
	case "":
		return Target{}, &ParseError{Reason: "missing scheme"}
	default:
		return Target{}, &ParseError{Reason: "unsupported scheme " + quoteToken(scheme)}
	}
	host := u.Hostname()
	if host == "" {
		return Target{}, &ParseError{Reason: "missing host"}
	}
	host, err = trimAbsolute(host)
	if err != nil {
		return Target{}, err
	}
	base, zone := splitZone(host)
	tgt := Target{Scheme: scheme, Host: base, Zone: zone, Port: defaultPort(scheme)}
	if port := u.Port(); port != "" {
		if !validPort(port) {
			return Target{}, &ParseError{Reason: "invalid port"}
		}
		tgt.Port = port
	}
	if ip := net.ParseIP(base); ip != nil {
		tgt.IP = ip
		tgt.IPLiteral = true
		return tgt, nil
	}
	if zone != "" {
		return Target{}, &ParseError{Reason: "invalid host"}
	}
	ascii, err := toASCII(base)
	if err != nil {
		return Target{}, err
	}
	tgt.ASCIIHost = ascii
	return tgt, nil
}

func defaultPort(scheme string) string {
	if scheme == SchemeHTTP {
		return PortHTTP
	}
	return PortHTTPS
}

func trimAbsolute(host string) (string, error) {
	if !strings.HasSuffix(host, ".") {
		return host, nil
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.HasSuffix(host, ".") {
		return "", &ParseError{Reason: "invalid host"}
	}
	return host, nil
}

func splitZone(host string) (string, string) {
	base, zone, ok := strings.Cut(host, "%")
	if !ok || net.ParseIP(base) == nil {
		return host, ""
	}
	return base, zone
}

func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535
}

func toASCII(host string) (string, error) {
	if needsIDNA(host) {
		ascii, err := idna.Lookup.ToASCII(host)
		if err != nil || ascii == "" {
			return "", &ParseError{Reason: "invalid internationalized host"}
		}
		return ascii, nil
	}
	if err := validateASCIIHost(host); err != nil {
		return "", err
	}
	return strings.ToLower(host), nil
}

func needsIDNA(host string) bool {
	for _, r := range host {
		if r > unicode.MaxASCII {
			return true
		}
	}
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(strings.ToLower(label), "xn--") {
			return true
		}
	}
	return false
}

func validateASCIIHost(host string) error {
	if host == "" || len(host) > 253 {
		return &ParseError{Reason: "invalid host"}
	}
	letter := false
	part := 0
	last := byte('.')
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_':
			letter = true
			part++
		case c >= '0' && c <= '9':
			part++
		case c == '-':
			if last == '.' {
				return &ParseError{Reason: "invalid host"}
			}
			part++
		case c == '.':
			if last == '.' || last == '-' || part == 0 || part > 63 {
				return &ParseError{Reason: "invalid host"}
			}
			part = 0
		default:
			return &ParseError{Reason: "invalid host"}
		}
		if part > 63 {
			return &ParseError{Reason: "invalid host"}
		}
		last = c
	}
	if last == '-' || last == '.' || part > 63 || !letter {
		return &ParseError{Reason: "invalid host"}
	}
	return nil
}

func quoteToken(s string) string {
	if s == "" || strings.ContainsAny(s, "\"\\") {
		return "invalid"
	}
	return `"` + s + `"`
}
