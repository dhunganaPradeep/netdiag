package redirect

import (
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Hop is one response in the redirect chain, including the first request.
// URL is the full request URL. Redaction happens at the output boundary.
type Hop struct {
	// Status is the HTTP status code of this response.
	Status int `json:"status"`
	// URL is the request URL, including userinfo and the query.
	URL string `json:"url"`
	// DNS is how long name resolution took. Zero when the hop reused a connection.
	DNS time.Duration `json:"-"`
	// Connect is how long the TCP dial took. Zero when the hop reused a connection.
	Connect time.Duration `json:"-"`
	// TLS is how long the TLS handshake took. Zero when the hop reused a connection or the scheme is http.
	TLS time.Duration `json:"-"`
	// TTFB is the time from a ready connection to the first response byte.
	TTFB time.Duration `json:"-"`
	// Reused reports that this hop did not open a new connection.
	Reused bool `json:"reused"`
	// TLSNote is a warning from a fresh TLS handshake, including an --insecure downgrade.
	TLSNote string `json:"tls_note,omitempty"`
}

// Track remembers normalized request URLs so a redirect loop can be named.
type Track struct {
	seen map[string]struct{}
}

// Observe records u. It reports whether that normalized URL was already seen.
func (t *Track) Observe(u *url.URL) bool {
	if t.seen == nil {
		t.seen = make(map[string]struct{})
	}
	key := Normalize(u)
	if _, ok := t.seen[key]; ok {
		return true
	}
	t.seen[key] = struct{}{}
	return false
}

// Normalize is the loop key: scheme, userinfo, host, non-default port, path, and raw query.
// The fragment is dropped. An empty path is /.
func Normalize(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := normHost(u.Hostname())
	port := u.Port()
	if port == "" {
		port = defaultPort(scheme)
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	if u.User != nil {
		b.WriteString(u.User.String())
		b.WriteByte('@')
	}
	if port == "" {
		b.WriteString(host)
	} else {
		b.WriteString(net.JoinHostPort(host, port))
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	b.WriteString(path)
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(u.RawQuery)
	}
	return b.String()
}

// CrossOrigin reports that a and b differ in scheme, host, or port.
func CrossOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return true
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return true
	}
	if normHost(a.Hostname()) != normHost(b.Hostname()) {
		return true
	}
	return portOrDefault(a) != portOrDefault(b)
}

func normHost(host string) string {
	if host == "" {
		return ""
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	trimmed := strings.TrimSuffix(host, ".")
	ascii, err := idna.Lookup.ToASCII(trimmed)
	if err != nil || ascii == "" {
		return strings.ToLower(trimmed)
	}
	return strings.ToLower(ascii)
}

func defaultPort(scheme string) string {
	switch scheme {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func portOrDefault(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	return defaultPort(strings.ToLower(u.Scheme))
}
