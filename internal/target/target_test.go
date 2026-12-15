package target

import (
	"net"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		raw       string
		scheme    string
		host      string
		ascii     string
		port      string
		ip        string
		zone      string
		literal   bool
		wantErr   string
		forbidErr string
	}{
		{
			name:   "https default port",
			raw:    "https://api.example.com/v1",
			scheme: SchemeHTTPS, host: "api.example.com", ascii: "api.example.com", port: PortHTTPS,
		},
		{
			name:   "http default port",
			raw:    "http://api.example.com",
			scheme: SchemeHTTP, host: "api.example.com", ascii: "api.example.com", port: PortHTTP,
		},
		{
			name:   "explicit port wins",
			raw:    "https://api.example.com:8443/v1",
			scheme: SchemeHTTPS, host: "api.example.com", ascii: "api.example.com", port: "8443",
		},
		{
			name:   "http explicit port",
			raw:    "http://api.example.com:8080",
			scheme: SchemeHTTP, host: "api.example.com", ascii: "api.example.com", port: "8080",
		},
		{
			name:   "uppercase scheme and host",
			raw:    "HTTPS://API.Example.COM/v1",
			scheme: SchemeHTTPS, host: "API.Example.COM", ascii: "api.example.com", port: PortHTTPS,
		},
		{
			name:   "trailing dot",
			raw:    "https://example.com./path",
			scheme: SchemeHTTPS, host: "example.com", ascii: "example.com", port: PortHTTPS,
		},
		{
			name:   "idn",
			raw:    "https://münchen.example/path",
			scheme: SchemeHTTPS, host: "münchen.example", ascii: "xn--mnchen-3ya.example", port: PortHTTPS,
		},
		{
			name:   "idn with port",
			raw:    "https://münchen.example:8443/",
			scheme: SchemeHTTPS, host: "münchen.example", ascii: "xn--mnchen-3ya.example", port: "8443",
		},
		{
			name:   "already punycode",
			raw:    "https://xn--mnchen-3ya.example/x",
			scheme: SchemeHTTPS, host: "xn--mnchen-3ya.example", ascii: "xn--mnchen-3ya.example", port: PortHTTPS,
		},
		{
			name:   "underscore label",
			raw:    "https://my_host.example/x",
			scheme: SchemeHTTPS, host: "my_host.example", ascii: "my_host.example", port: PortHTTPS,
		},
		{
			name:   "ipv4 literal",
			raw:    "http://192.0.2.10:8080/a",
			scheme: SchemeHTTP, host: "192.0.2.10", port: "8080", ip: "192.0.2.10", literal: true,
		},
		{
			name:   "ipv6 literal",
			raw:    "https://[2001:db8::1]/",
			scheme: SchemeHTTPS, host: "2001:db8::1", port: PortHTTPS, ip: "2001:db8::1", literal: true,
		},
		{
			name:   "ipv6 literal with port",
			raw:    "https://[2001:db8::1]:8443/health",
			scheme: SchemeHTTPS, host: "2001:db8::1", port: "8443", ip: "2001:db8::1", literal: true,
		},
		{
			name:   "ipv6 zone",
			raw:    "https://[fe80::1%25eth0]/",
			scheme: SchemeHTTPS, host: "fe80::1", port: PortHTTPS, ip: "fe80::1", zone: "eth0", literal: true,
		},
		{ //nolint:gosec // G101 fixture must not leak into errors
			name:   "userinfo and query are dropped",
			raw:    "https://user:s3cret@api.example.com/path?token=s3cret",
			scheme: SchemeHTTPS, host: "api.example.com", ascii: "api.example.com", port: PortHTTPS,
			forbidErr: "s3cret",
		},
		{name: "empty", raw: "", wantErr: "missing URL"},
		{name: "blank", raw: "   ", wantErr: "missing URL"},
		{name: "missing scheme", raw: "api.example.com", wantErr: "missing scheme"},
		{name: "scheme relative", raw: "//api.example.com", wantErr: "missing scheme"},
		{name: "unsupported scheme", raw: "ftp://example.com/file", wantErr: `unsupported scheme "ftp"`},
		{ //nolint:gosec // G101 fixture must not leak into errors
			name: "scheme error hides userinfo", raw: "ftp://user:s3cret@files.example/a?token=s3cret",
			wantErr: `unsupported scheme "ftp"`, forbidErr: "s3cret",
		},
		{name: "missing host", raw: "https:///path", wantErr: "missing host"},
		{ //nolint:gosec // G101 fixture must not leak into errors
			name: "invalid url hides userinfo", raw: "https://user:s3cret@[", wantErr: "invalid URL", forbidErr: "s3cret",
		},
		{name: "leading hyphen", raw: "https://-bad.example/", wantErr: "invalid host"},
		{name: "empty label", raw: "https://example..com/", wantErr: "invalid host"},
		{name: "double trailing dot", raw: "https://example.com../", wantErr: "invalid host"},
		{name: "numeric name", raw: "https://1.2.3/", wantErr: "invalid host"},
		{name: "bad idn hyphen", raw: "https://münchen-.example/", wantErr: "invalid internationalized host"},
		{name: "port zero", raw: "https://example.com:0/", wantErr: "invalid port"},
		{name: "port too big", raw: "https://example.com:65536/", wantErr: "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(tt.raw)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("Parse() = %+v, want error %q", got, tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error %q, want substring %q", err.Error(), tt.wantErr)
				}
				if tt.forbidErr != "" && strings.Contains(err.Error(), tt.forbidErr) {
					t.Fatalf("error %q contains %q", err.Error(), tt.forbidErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if tt.forbidErr != "" {
				for _, field := range []string{got.Scheme, got.Host, got.ASCIIHost, got.Port, got.Zone} {
					if strings.Contains(field, tt.forbidErr) {
						t.Fatalf("field %q contains %q", field, tt.forbidErr)
					}
				}
			}
			if got.Scheme != tt.scheme || got.Host != tt.host || got.ASCIIHost != tt.ascii || got.Port != tt.port || got.Zone != tt.zone || got.IPLiteral != tt.literal {
				t.Fatalf("Parse() = %+v", got)
			}
			if tt.ip == "" {
				if got.IP != nil {
					t.Fatalf("IP = %v, want nil", got.IP)
				}
				return
			}
			if !got.IP.Equal(net.ParseIP(tt.ip)) {
				t.Fatalf("IP = %v, want %s", got.IP, tt.ip)
			}
		})
	}
}
