package report

import (
	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/httpdiag"
	"github.com/dhunganapradeep/netdiag/internal/redirect"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

// DNSDetails is the DNS phase object.
// Every timer is an integer microsecond count. The phase clock is duration_us.
type DNSDetails struct {
	// Addresses are the A and AAAA records.
	Addresses DNSAddresses `json:"addresses"`
	// CNAMEChain is the CNAME targets in order, not including the queried name.
	CNAMEChain []string `json:"cname_chain"`
	// Resolver is the server that answered.
	Resolver string `json:"resolver"`
	// Queries are the A query and then the AAAA query.
	Queries []DNSQuery `json:"queries"`
	// Degraded is set when the system resolver hid RCODE, TTL, or the CNAME chain.
	Degraded bool `json:"degraded"`
	// QueriedName is the ASCII name that was looked up.
	QueriedName string `json:"queried_name"`
	// Note explains a degraded classification or another caveat.
	Note string `json:"note"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason"`
	// Error is the redacted phase error, or empty.
	Error string `json:"error"`
}

// DNSAddresses groups records by family.
type DNSAddresses struct {
	// V4 are the A records.
	V4 []DNSAddress `json:"v4"`
	// V6 are the AAAA records.
	V6 []DNSAddress `json:"v6"`
}

// DNSAddress is one A or AAAA record.
type DNSAddress struct {
	// IP is the address text.
	IP string `json:"ip"`
	// TTL is the record TTL in seconds. Null means the resolver did not report one.
	TTL *uint32 `json:"ttl"`
}

// DNSQuery is one A or AAAA lookup.
type DNSQuery struct {
	// Type is A or AAAA.
	Type string `json:"type"`
	// RCode is the DNS RCODE name, or empty when no message arrived.
	RCode string `json:"rcode"`
	// Class is the classification id.
	Class string `json:"class"`
	// DurationUS is how long this query took, in integer microseconds.
	DurationUS int64 `json:"duration_us"`
	// Resolver is the server that answered this query.
	Resolver string `json:"resolver"`
	// Error is the transport error text, when there is one.
	Error string `json:"error"`
}

// TCPDetails is the TCP phase object.
type TCPDetails struct {
	// Port is the port from the URL.
	Port string `json:"port"`
	// Winner is the family whose connection was kept. Empty when nothing connected.
	Winner string `json:"winner"`
	// WinnerAddress is the host:port whose connection was kept.
	WinnerAddress string `json:"winner_address"`
	// GraceUS is the grace window that cut off the losing dial, in integer microseconds.
	GraceUS int64 `json:"grace_us"`
	// Attempts are the dials.
	Attempts []TCPAttempt `json:"attempts"`
	// NotTried lists IPv6 addresses that were not dialed because this host
	// has no route to global IPv6. Omitted when empty.
	NotTried []string `json:"not_tried,omitempty"`
	// Omitted is how many addresses were over the per-family cap and not dialed.
	Omitted int `json:"addresses_omitted"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason"`
	// Error is the redacted phase error, or empty.
	Error string `json:"error"`
}

// TCPAttempt is one address's dial.
type TCPAttempt struct {
	// Family is v4 or v6.
	Family string `json:"family"`
	// Address is host:port, the socket that was dialed.
	Address string `json:"address"`
	// Outcome is connected, timeout, refused, or another class.
	Outcome string `json:"outcome"`
	// DurationUS is how long the attempt ran, in integer microseconds.
	DurationUS int64 `json:"duration_us"`
	// Error is the dial error text, when there is one.
	Error string `json:"error"`
}

// TLSDetails is the TLS phase object.
type TLSDetails struct {
	// Protocol is the negotiated TLS version.
	Protocol string `json:"protocol"`
	// Cipher is the negotiated cipher suite name.
	Cipher string `json:"cipher"`
	// ALPN is the negotiated application protocol.
	ALPN string `json:"alpn"`
	// Certificates are the peer certificates, leaf first.
	Certificates []TLSCert `json:"certificates"`
	// Class is the stable classification id.
	Class string `json:"class"`
	// Insecure is set when --insecure downgraded a verification failure to a warning.
	Insecure bool `json:"insecure"`
	// DaysToExpiry is days until the leaf notAfter. Null when there is no leaf.
	DaysToExpiry *int `json:"days_to_expiry"`
	// Address is the host:port the fields above describe.
	Address string `json:"address"`
	// Addresses is one entry per handshake when more than one address connected.
	// Omitted otherwise.
	Addresses []TLSAddress `json:"addresses,omitempty"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason"`
	// Error is the redacted phase error, or empty.
	Error string `json:"error"`
}

// TLSAddress is one address's handshake.
type TLSAddress struct {
	// Address is the host:port that was dialed.
	Address string `json:"address"`
	// Status is PASS, WARN, or FAIL.
	Status string `json:"status"`
	// Class is the stable classification id.
	Class string `json:"class"`
	// FingerprintSHA256 is the leaf fingerprint, or empty without a certificate.
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	// NotAfter is the leaf's expiry, RFC 3339, or empty without a certificate.
	NotAfter string `json:"not_after"`
	// DurationUS is how long the handshake ran, in integer microseconds.
	DurationUS int64 `json:"duration_us"`
	// Error is the redacted error, or empty.
	Error string `json:"error"`
}

// TLSCert is one certificate in handshake order.
type TLSCert struct {
	// Subject is the certificate subject.
	Subject string `json:"subject"`
	// Issuer is the certificate issuer.
	Issuer string `json:"issuer"`
	// SANs are the DNS names, IP addresses, emails, and URIs on the certificate.
	SANs []string `json:"sans"`
	// NotBefore is the start of the validity window, RFC 3339.
	NotBefore string `json:"not_before"`
	// NotAfter is the end of the validity window, RFC 3339.
	NotAfter string `json:"not_after"`
	// KeyType is the public key algorithm.
	KeyType string `json:"key_type"`
	// KeySize is the public key size in bits.
	KeySize int `json:"key_size"`
	// SignatureAlgorithm is the certificate signature algorithm.
	SignatureAlgorithm string `json:"signature_algorithm"`
	// FingerprintSHA256 is the lowercase hex SHA-256 of the raw certificate.
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	// AIA reports whether the certificate has an authority information access extension.
	AIA bool `json:"aia"`
}

// HTTPDetails is the HTTP phase object.
type HTTPDetails struct {
	// StatusCode is the final response code. Zero when the request did not complete.
	StatusCode int `json:"status_code"`
	// TTFBUS is the final hop's time to first byte, in integer microseconds.
	TTFBUS int64 `json:"ttfb_us"`
	// TotalUS is the phase duration, in integer microseconds.
	TotalUS int64 `json:"total_us"`
	// Protocol is HTTP/1.1 or h2.
	Protocol string `json:"protocol"`
	// Method is GET or HEAD.
	Method string `json:"method"`
	// Hops are the responses, including the first request.
	Hops []HTTPHop `json:"hops"`
	// Headers are the allowlisted final response headers.
	Headers []HTTPHeader `json:"headers"`
	// Date is the local-clock comparison. Null when the header is missing.
	Date *HTTPDate `json:"date"`
	// Downgrade is set when an https request was followed by an http URL.
	Downgrade bool `json:"downgrade"`
	// InsecureTLS is set when a later hop's certificate failed and --insecure continued.
	InsecureTLS bool `json:"insecure_tls"`
	// ProxyNote is set when a proxy environment variable is present.
	ProxyNote string `json:"proxy_note"`
	// ProxyEnv names the proxy variables that were set. Values are not copied.
	ProxyEnv []string `json:"proxy_env"`
	// Reason is why the phase was skipped, when it was.
	Reason string `json:"reason"`
	// Error is the redacted phase error, or empty.
	Error string `json:"error"`
}

// HTTPHop is one response in the redirect chain.
type HTTPHop struct {
	// Status is the HTTP status code of this response.
	Status int `json:"status"`
	// URL is the redacted request URL.
	URL string `json:"url"`
	// DNSUS is how long name resolution took, in integer microseconds.
	DNSUS int64 `json:"dns_us"`
	// ConnectUS is how long the TCP dial took, in integer microseconds.
	ConnectUS int64 `json:"connect_us"`
	// TLSUS is how long the TLS handshake took, in integer microseconds.
	TLSUS int64 `json:"tls_us"`
	// TTFBUS is the time from a ready connection to the first response byte, in integer microseconds.
	TTFBUS int64 `json:"ttfb_us"`
	// Reused reports that this hop did not open a new connection.
	Reused bool `json:"reused"`
	// TLSNote is a warning from a fresh TLS handshake.
	TLSNote string `json:"tls_note"`
}

// HTTPHeader is one recorded response header.
type HTTPHeader struct {
	// Name is the field name.
	Name string `json:"name"`
	// Value is the redacted field value.
	Value string `json:"value"`
}

// HTTPDate is the comparison of the local clock to the response Date header.
type HTTPDate struct {
	// Date is the parsed header in RFC 3339 UTC.
	Date string `json:"date"`
	// SkewUS is local time minus the Date header, in integer microseconds.
	// Negative means the local clock is behind the server.
	SkewUS int64 `json:"skew_us"`
	// Skewed is set when the absolute skew is greater than five minutes.
	Skewed bool `json:"skewed"`
}

func (DNSDetails) phaseDetail()  {}
func (TCPDetails) phaseDetail()  {}
func (TLSDetails) phaseDetail()  {}
func (HTTPDetails) phaseDetail() {}

func detailFor(res check.Result) PhaseDetail {
	switch res.Name {
	case "dns":
		return dnsDetail(res)
	case "tcp":
		return tcpDetail(res)
	case "tls":
		return tlsDetail(res)
	default:
		return httpDetail(res)
	}
}

func dnsDetail(res check.Result) DNSDetails {
	out := DNSDetails{
		Addresses:  DNSAddresses{V4: []DNSAddress{}, V6: []DNSAddress{}},
		CNAMEChain: []string{},
		Queries:    []DNSQuery{},
		Error:      errText(res.Err),
	}
	d, ok := dnsDetailsOf(res.Details)
	if !ok {
		return out
	}
	out.Addresses = DNSAddresses{V4: dnsAddrs(d.Addresses.V4), V6: dnsAddrs(d.Addresses.V6)}
	out.CNAMEChain = cleanList(d.CNAMEChain)
	out.Resolver = clean(d.Resolver)
	out.Queries = dnsQueries(d.Queries)
	out.Degraded = d.Degraded
	out.QueriedName = clean(d.QueriedName)
	out.Note = clean(d.Note)
	out.Reason = clean(d.Reason)
	return out
}

func dnsDetailsOf(v any) (dns.Details, bool) {
	switch d := v.(type) {
	case dns.Details:
		return d, true
	case *dns.Details:
		if d == nil {
			return dns.Details{}, false
		}
		return *d, true
	default:
		return dns.Details{}, false
	}
}

func dnsAddrs(in []dns.Address) []DNSAddress {
	out := make([]DNSAddress, 0, len(in))
	for _, addr := range in {
		out = append(out, DNSAddress{IP: clean(addr.IP), TTL: cloneUint32(addr.TTL)})
	}
	return out
}

func dnsQueries(in []dns.Query) []DNSQuery {
	out := make([]DNSQuery, 0, len(in))
	for _, q := range in {
		out = append(out, DNSQuery{
			Type:       clean(q.Type),
			RCode:      clean(q.RCode),
			Class:      clean(q.Class),
			DurationUS: durationUS(q.Duration),
			Resolver:   clean(q.Resolver),
			Error:      clean(q.Error),
		})
	}
	return out
}

func tcpDetail(res check.Result) TCPDetails {
	out := TCPDetails{Attempts: []TCPAttempt{}, Error: errText(res.Err)}
	d, ok := tcpDetailsOf(res.Details)
	if !ok {
		return out
	}
	out.Port = clean(d.Port)
	out.Winner = clean(d.Winner)
	out.WinnerAddress = clean(d.WinnerAddress)
	out.Omitted = d.Omitted
	out.GraceUS = durationUS(d.Grace)
	out.Reason = clean(d.Reason)
	if len(d.NotTried) > 0 {
		out.NotTried = cleanList(d.NotTried)
	}
	out.Attempts = make([]TCPAttempt, 0, len(d.Attempts))
	for _, a := range d.Attempts {
		out.Attempts = append(out.Attempts, TCPAttempt{
			Family:     clean(a.Family),
			Address:    clean(a.Address),
			Outcome:    clean(a.Outcome),
			DurationUS: durationUS(a.Duration),
			Error:      clean(a.Error),
		})
	}
	return out
}

func tcpDetailsOf(v any) (tcp.Details, bool) {
	switch d := v.(type) {
	case tcp.Details:
		return d, true
	case *tcp.Details:
		if d == nil {
			return tcp.Details{}, false
		}
		return *d, true
	default:
		return tcp.Details{}, false
	}
}

func tlsDetail(res check.Result) TLSDetails {
	out := TLSDetails{Certificates: []TLSCert{}, Error: errText(res.Err)}
	d, ok := tlsDetailsOf(res.Details)
	if !ok {
		return out
	}
	out.Protocol = clean(d.Protocol)
	out.Cipher = clean(d.Cipher)
	out.ALPN = clean(d.ALPN)
	out.Class = clean(d.Class)
	out.Insecure = d.Insecure
	out.DaysToExpiry = cloneInt(d.DaysToExpiry)
	out.Address = clean(d.Address)
	for _, a := range d.Addresses {
		out.Addresses = append(out.Addresses, TLSAddress{
			Address:           clean(a.Address),
			Status:            clean(string(a.Status)),
			Class:             clean(a.Class),
			FingerprintSHA256: clean(a.FingerprintSHA256),
			NotAfter:          clean(a.NotAfter),
			DurationUS:        durationUS(a.Duration),
			Error:             clean(a.Error),
		})
	}
	out.Reason = clean(d.Reason)
	out.Certificates = make([]TLSCert, 0, len(d.Certificates))
	for _, c := range d.Certificates {
		out.Certificates = append(out.Certificates, TLSCert{
			Subject:            clean(c.Subject),
			Issuer:             clean(c.Issuer),
			SANs:               cleanList(c.SANs),
			NotBefore:          clean(c.NotBefore),
			NotAfter:           clean(c.NotAfter),
			KeyType:            clean(c.KeyType),
			KeySize:            c.KeySize,
			SignatureAlgorithm: clean(c.SignatureAlgorithm),
			FingerprintSHA256:  clean(c.FingerprintSHA256),
			AIA:                c.AIA,
		})
	}
	return out
}

func tlsDetailsOf(v any) (tlsdiag.Details, bool) {
	switch d := v.(type) {
	case tlsdiag.Details:
		return d, true
	case *tlsdiag.Details:
		if d == nil {
			return tlsdiag.Details{}, false
		}
		return *d, true
	default:
		return tlsdiag.Details{}, false
	}
}

func httpDetail(res check.Result) HTTPDetails {
	out := HTTPDetails{
		Hops:     []HTTPHop{},
		Headers:  []HTTPHeader{},
		ProxyEnv: []string{},
		Error:    errText(res.Err),
	}
	d, ok := httpDetailsOf(res.Details)
	if !ok {
		return out
	}
	out.StatusCode = d.StatusCode
	out.TTFBUS = durationUS(d.TTFB)
	out.TotalUS = durationUS(d.Total)
	out.Protocol = clean(d.Protocol)
	out.Method = clean(d.Method)
	out.Downgrade = d.Downgrade
	out.InsecureTLS = d.InsecureTLS
	out.ProxyNote = clean(d.ProxyNote)
	out.ProxyEnv = cleanList(d.ProxyEnv)
	out.Reason = clean(d.Reason)
	out.Hops = make([]HTTPHop, 0, len(d.Hops))
	for _, hop := range d.Hops {
		out.Hops = append(out.Hops, httpHop(hop))
	}
	out.Headers = make([]HTTPHeader, 0, len(d.Headers))
	for _, hdr := range d.Headers {
		out.Headers = append(out.Headers, HTTPHeader{Name: clean(hdr.Name), Value: clean(hdr.Value)})
	}
	if d.Date != nil {
		out.Date = &HTTPDate{Date: clean(d.Date.Date), SkewUS: d.Date.Skew.Microseconds(), Skewed: d.Date.Skewed}
	}
	return out
}

func httpHop(hop redirect.Hop) HTTPHop {
	return HTTPHop{
		Status:    hop.Status,
		URL:       clean(hop.URL),
		DNSUS:     durationUS(hop.DNS),
		ConnectUS: durationUS(hop.Connect),
		TLSUS:     durationUS(hop.TLS),
		TTFBUS:    durationUS(hop.TTFB),
		Reused:    hop.Reused,
		TLSNote:   clean(hop.TLSNote),
	}
}

func httpDetailsOf(v any) (httpdiag.Details, bool) {
	switch d := v.(type) {
	case httpdiag.Details:
		return d, true
	case *httpdiag.Details:
		if d == nil {
			return httpdiag.Details{}, false
		}
		return *d, true
	default:
		return httpdiag.Details{}, false
	}
}

func cloneUint32(p *uint32) *uint32 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
