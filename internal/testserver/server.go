package testserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/testserver/certs"
)

// Options configures a fault server.
type Options struct {
	// Addr is the bind IP. Empty means 127.0.0.1.
	Addr string
	// AllowNonlocal permits a bind address that is not a loopback IP.
	AllowNonlocal bool
	// AdvertiseIP is the IPv4 address DNS answers with and the manifest publishes.
	// Empty uses the bind address when that address is a specific IPv4 address,
	// and 127.0.0.1 when the bind address is unspecified.
	AdvertiseIP string
	// AdvertiseIP6 is the IPv6 address used for the broken-IPv6 scenario.
	// The shared AAAA answers use it only when a listener bound that address.
	AdvertiseIP6 string
	// DNSPort is the DNS UDP and TCP port. Zero chooses an ephemeral port.
	DNSPort int
	// PacketDrop installs iptables and ip6tables DROP rules for the blackhole
	// scenarios. A failure is recorded on the scenario and does not fail Start.
	PacketDrop bool
	// CAPath is where the PEM CA is written. Empty uses a temporary file.
	CAPath string
	// ruleExec runs a firewall command. Nil uses exec.CommandContext.
	// Tests set it so Start does not change the host firewall.
	ruleExec ruleExec
}

// Server is a running fault registry.
type Server struct {
	dnsAddr      string
	caPath       string
	removeCA     bool
	v6           bool
	scenarios    []Scenario
	cancel       context.CancelFunc
	stops        []func()
	httpsAccepts *countingListener
}

// Start listens, writes the CA, and fills scenario URLs.
// Cancel ctx to stop. Close also stops the server.
func Start(ctx context.Context, opt Options) (*Server, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	host := opt.Addr
	if host == "" {
		host = "127.0.0.1"
	}
	if err := validateBind(host, opt.AllowNonlocal); err != nil {
		cancel()
		return nil, err
	}
	if opt.DNSPort < 0 || opt.DNSPort > 65535 {
		cancel()
		return nil, fmt.Errorf("dns port %d: out of range", opt.DNSPort)
	}
	adv4, err := parseAdvertise(opt.AdvertiseIP, false)
	if err != nil {
		cancel()
		return nil, err
	}
	adv6, err := parseAdvertise(opt.AdvertiseIP6, true)
	if err != nil {
		cancel()
		return nil, err
	}
	ip := net.ParseIP(host)
	v4 := net.IPv4(127, 0, 0, 1)
	if adv4 != nil {
		v4 = adv4
	} else if ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
		v4 = ip.To4()
	}
	var v6ip net.IP
	if adv6 != nil {
		v6ip = adv6
	} else if ip != nil && ip.IsLoopback() && loopbackV6() {
		v6ip = net.ParseIP("::1")
	}
	srv := &Server{cancel: cancel, v6: v6ip != nil}
	srv.stop(cancel)

	now := time.Now()
	auth, err := certs.NewAuthority(now)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	caPath, remove, err := writeCA(opt.CAPath, auth.RootPEM())
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	srv.caPath = caPath
	srv.removeCA = remove
	rows := catalog()

	httpsLn, v6Ln, httpsPort, v6up, err := listenHTTPS(ctx, host, v6ip)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	srv.v6 = v6up
	var answer6 net.IP
	if v6up {
		answer6 = v6ip
	}
	for i := range rows {
		rows[i].V6 = v6up
	}
	srv.stop(func() { _ = httpsLn.Close() })
	if v6Ln != nil {
		srv.stop(func() { _ = v6Ln.Close() })
	}

	plainLn, plainPort, err := listenPort(ctx, host, 0)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	srv.stop(func() { _ = plainLn.Close() })

	ports := map[string]int{"https": httpsPort, "http": plainPort}
	if addr, stop, berr := listenBlackhole(); berr == nil {
		srv.stop(stop)
		ports["blackhole"] = portOf(addr)
	} else if errors.Is(berr, errBlackholeUnsupported) {
		ports["blackhole"] = 1
	} else {
		_ = srv.Close()
		return nil, berr
	}

	specials := []string{"refused", "reset", "plain", "alert", "reseths", "stallhs"}
	listeners := map[string]net.Listener{}
	for _, name := range specials {
		var ln net.Listener
		var lerr error
		if name == "refused" {
			ln, lerr = refuseListener(ctx, host)
		} else {
			ln, lerr = listen(ctx, net.JoinHostPort(host, "0"))
		}
		if lerr != nil {
			_ = srv.Close()
			return nil, lerr
		}
		listeners[name] = ln
		if name != "refused" {
			srv.stop(func() { _ = ln.Close() })
		}
		ports[name] = portOf(ln.Addr().String())
	}
	for _, name := range []string{"drop", "v6drop"} {
		ln, lerr := listen(ctx, net.JoinHostPort(host, "0"))
		if lerr != nil {
			_ = srv.Close()
			return nil, lerr
		}
		listeners[name] = ln
		srv.stop(func() { _ = ln.Close() })
		ports[name] = portOf(ln.Addr().String())
	}

	certsByHost, tlsCerts, err := issueCerts(auth, rows, now)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	v6Certs, err := issueV6Certs(auth, now)
	if err != nil {
		_ = srv.Close()
		return nil, err
	}
	if err := finishURLs(rows, ports); err != nil {
		_ = srv.Close()
		return nil, err
	}
	plans := dnsPlans(rows)
	dropOK, dropReason, v6OK, v6Reason, v6Drop := srv.installDrops(ctx, opt, adv6, ports["drop"], ports["v6drop"])
	udp, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(opt.DNSPort)))
	if err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("dns udp: %w", err)
	}
	srv.stop(func() { _ = udp.Close() })
	dnsTCP, err := listen(ctx, udp.LocalAddr().String())
	if err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("dns tcp: %w", err)
	}
	srv.stop(func() { _ = dnsTCP.Close() })
	dns := dnsServer{plans: plans, v4: v4, v6: answer6, v6Drop: v6Drop}
	serveDNS(ctx, udp, dnsTCP, dns.answer)
	boundHost, dnsPort, err := net.SplitHostPort(udp.LocalAddr().String())
	if err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("dns addr: %w", err)
	}
	pubHost := boundHost
	if adv4 != nil {
		pubHost = adv4.String()
	} else if bound := net.ParseIP(boundHost); bound != nil && bound.IsUnspecified() {
		pubHost = v4.String()
	}
	srv.dnsAddr = net.JoinHostPort(pubHost, dnsPort)
	for i := range rows {
		rows[i].Local = v4.IsLoopback()
		rows[i].Drop = dropOK
		rows[i].dropReason = dropReason
		rows[i].V6Drop = v6OK
		rows[i].v6Reason = v6Reason
	}

	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, ok := tlsCerts[hello.ServerName]
			if !ok {
				return nil, fmt.Errorf("no certificate for %s", hello.ServerName)
			}
			return cert, nil
		},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			return specialTLS(hello.ServerName, tlsCerts), nil
		},
	}
	app := httpApp{httpsPort: httpsPort, httpPort: plainPort}
	quiet := log.New(io.Discard, "", 0)
	httpsSrv := &http.Server{
		Handler:           app,
		ErrorLog:          quiet,
		ReadHeaderTimeout: 2 * time.Second,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	plainSrv := &http.Server{
		Handler:           http.HandlerFunc(app.ServePlain),
		ErrorLog:          quiet,
		ReadHeaderTimeout: 2 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	counted := &countingListener{Listener: httpsLn}
	srv.httpsAccepts = counted
	go func() { _ = httpsSrv.Serve(tls.NewListener(counted, cfg)) }()
	if v6Ln != nil {
		cfg6 := cfg.Clone()
		cfg6.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert, ok := v6Certs[hello.ServerName]; ok {
				return cert, nil
			}
			return cfg.GetCertificate(hello)
		}
		go func() { _ = httpsSrv.Serve(tls.NewListener(v6Ln, cfg6)) }()
	}
	if ln := listeners["v6drop"]; ln != nil {
		go func() { _ = httpsSrv.Serve(tls.NewListener(ln, cfg)) }()
	}
	go func() { _ = plainSrv.Serve(plainLn) }()
	srv.stop(func() {
		shut, cancelShut := context.WithTimeout(context.Background(), time.Second)
		defer cancelShut()
		_ = httpsSrv.Shutdown(shut)
		_ = plainSrv.Shutdown(shut)
	})
	serveRaw(ctx, listeners["reset"], resetAfterConnect)
	serveRaw(ctx, listeners["alert"], writeAlert)
	serveRaw(ctx, listeners["plain"], writePlainHTTP)
	serveRaw(ctx, listeners["reseths"], resetAfterRead)
	serveRaw(ctx, listeners["stallhs"], func(c net.Conn) { stallConn(ctx, c) })
	_ = certsByHost
	srv.scenarios = rows
	return srv, nil
}

// HTTPSAccepts is how many TCP connections the shared HTTPS listener has accepted.
// The IPv6 listener and the special-case ports are not included.
func (s *Server) HTTPSAccepts() int64 {
	if s == nil || s.httpsAccepts == nil {
		return 0
	}
	return s.httpsAccepts.n.Load()
}

// DNSAddr is the UDP and TCP resolver address, host:port.
func (s *Server) DNSAddr() string {
	if s == nil {
		return ""
	}
	return s.dnsAddr
}

// CAPath is the PEM file passed to --cacert.
func (s *Server) CAPath() string {
	if s == nil {
		return ""
	}
	return s.caPath
}

// Scenarios returns the registry with URLs filled in.
func (s *Server) Scenarios() []Scenario {
	if s == nil {
		return nil
	}
	out := make([]Scenario, len(s.scenarios))
	copy(out, s.scenarios)
	return out
}

// Manifest writes dns, ca, and one scenario line.
// A scenario line is name, url, diagnosis, exit, timeout, and skip reason,
// separated by tabs. The skip reason is empty when the scenario should run.
func (s *Server) Manifest(w io.Writer) error {
	if s == nil {
		return errors.New("manifest: server is nil")
	}
	if _, err := fmt.Fprintf(w, "dns\t%s\nca\t%s\n", s.dnsAddr, s.caPath); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	for _, sc := range s.scenarios {
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n",
			sc.Name, sc.URL, sc.Diagnosis, sc.Exit, sc.Timeout, sc.SkipReason()); err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
	}
	return nil
}

// WriteManifest writes Manifest to path by renaming a temporary file in the same directory.
func (s *Server) WriteManifest(path string) error {
	if s == nil {
		return errors.New("manifest: server is nil")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".manifest-*")
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := s.Manifest(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil { //nolint:gosec // G302 the manifest has no secrets; the demo script reads it
		_ = f.Close()
		return fmt.Errorf("manifest: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	ok = true
	return nil
}

// Close stops listeners and removes a temporary CA file.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	if s.cancel != nil {
		s.cancel()
	}
	for i := len(s.stops) - 1; i >= 0; i-- {
		s.stops[i]()
	}
	s.stops = nil
	if s.removeCA && s.caPath != "" {
		return os.Remove(s.caPath)
	}
	return nil
}

func (s *Server) stop(fn func()) {
	s.stops = append(s.stops, fn)
}

func writeCA(path string, pemBytes []byte) (string, bool, error) {
	remove := false
	if path == "" {
		f, err := os.CreateTemp("", "netdiag-ca-*.pem")
		if err != nil {
			return "", false, fmt.Errorf("ca file: %w", err)
		}
		path = f.Name()
		if err := f.Close(); err != nil {
			return "", false, fmt.Errorf("ca file: %w", err)
		}
		remove = true
	}
	if err := os.WriteFile(path, pemBytes, 0o644); err != nil { //nolint:gosec // G306 certificate, not a key; the demo container reads it as non-root
		if remove {
			_ = os.Remove(path)
		}
		return "", false, fmt.Errorf("ca file: %w", err)
	}
	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302 certificate, not a key; the demo container reads it as non-root
		if remove {
			_ = os.Remove(path)
		}
		return "", false, fmt.Errorf("ca file: %w", err)
	}
	return path, remove, nil
}

func listen(ctx context.Context, addr string) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
}

func listenHTTPS(ctx context.Context, host string, v6ip net.IP) (net.Listener, net.Listener, int, bool, error) {
	if v6ip == nil {
		ln, port, err := listenPort(ctx, host, 0)
		return ln, nil, port, false, err
	}
	for range 8 {
		ln, port, err := listenPort(ctx, host, 0)
		if err != nil {
			return nil, nil, 0, false, err
		}
		v6, err := listen(ctx, net.JoinHostPort(v6ip.String(), strconv.Itoa(port)))
		if err == nil {
			return ln, v6, port, true, nil
		}
		_ = ln.Close()
	}
	ln, port, err := listenPort(ctx, host, 0)
	if err != nil {
		return nil, nil, 0, false, err
	}
	return ln, nil, port, false, nil
}

func listenPort(ctx context.Context, host string, port int) (net.Listener, int, error) {
	ln, err := listen(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, 0, fmt.Errorf("listen %s: %w", host, err)
	}
	return ln, portOf(ln.Addr().String()), nil
}

func refuseListener(ctx context.Context, host string) (net.Listener, error) {
	ln, err := listen(ctx, net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, fmt.Errorf("refused port: %w", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		return nil, fmt.Errorf("refused port: %w", err)
	}
	return &closedListener{addr: addr}, nil
}

type countingListener struct {
	net.Listener
	n atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.n.Add(1)
	return c, nil
}

type closedListener struct{ addr string }

func (c *closedListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (c *closedListener) Close() error              { return nil }
func (c *closedListener) Addr() net.Addr            { return closedAddr{c.addr} }

type closedAddr struct{ addr string }

func (c closedAddr) Network() string { return "tcp" }
func (c closedAddr) String() string  { return c.addr }

func portOf(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return n
}

func finishURLs(rows []Scenario, ports map[string]int) error {
	for i := range rows {
		sc := &rows[i]
		switch sc.listen {
		case "dns":
			sc.URL = "https://" + sc.host + "/health"
		case "https":
			sc.URL = "https://" + net.JoinHostPort(sc.host, strconv.Itoa(ports["https"])) + "/"
		default:
			port, ok := ports[sc.listen]
			if !ok || port == 0 {
				return fmt.Errorf("scenario %s: no listener %s", sc.Name, sc.listen)
			}
			sc.URL = "https://" + net.JoinHostPort(sc.host, strconv.Itoa(port)) + "/"
		}
	}
	return nil
}

func dnsPlans(rows []Scenario) map[string]dnsKind {
	plans := map[string]dnsKind{
		"crossb.test":    dnsA,
		"mid.chain.test": dnsA,
		"end.chain.test": dnsA,
		"b.loop.test":    dnsLoop,
	}
	for _, sc := range rows {
		plans[sc.host] = sc.dns
	}
	return plans
}

func issueCerts(auth certs.Authority, rows []Scenario, now time.Time) (map[string]certs.Bundle, map[string]*tls.Certificate, error) {
	need := map[string]Scenario{}
	for _, sc := range rows {
		if sc.listen != "https" && sc.listen != "v6drop" {
			continue
		}
		need[sc.host] = sc
	}
	need["crossb.test"] = Scenario{host: "crossb.test", cert: "valid"}
	bundles := map[string]certs.Bundle{}
	out := map[string]*tls.Certificate{}
	for host, sc := range need {
		req := certs.Request{Kind: certKind(sc.cert), Host: host, Now: now, SubjectCN: sc.subject}
		var bundle certs.Bundle
		var err error
		if req.Kind == certs.KindSelfSigned {
			bundle, err = certs.Issue(req)
		} else {
			bundle, err = auth.Issue(req)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("certificate %s: %w", host, err)
		}
		cert := bundle.Server
		bundles[host] = bundle
		out[host] = &cert
	}
	return bundles, out, nil
}

// issueV6Certs are the certificates only the IPv6 listener presents.
func issueV6Certs(auth certs.Authority, now time.Time) (map[string]*tls.Certificate, error) {
	out := map[string]*tls.Certificate{}
	for host, kind := range map[string]string{hostMixed: certs.KindExpired, hostDiffers: certs.KindValid} {
		bundle, err := auth.Issue(certs.Request{Kind: kind, Host: host, Now: now})
		if err != nil {
			return nil, fmt.Errorf("certificate %s: %w", host, err)
		}
		out[host] = &bundle.Server
	}
	return out, nil
}

func certKind(kind string) string {
	switch kind {
	case "expired":
		return certs.KindExpired
	case "notyet":
		return certs.KindNotYetValid
	case "self":
		return certs.KindSelfSigned
	case "wrong":
		return certs.KindWrongHost
	case "incomplete":
		return certs.KindMissingIntermediate
	default:
		return certs.KindValid
	}
}

func specialTLS(name string, certs map[string]*tls.Certificate) *tls.Config {
	cert := certs[name]
	switch name {
	case "legacy.test":
		if cert == nil {
			return nil
		}
		return &tls.Config{ //nolint:gosec // G402: this peer is the TLS 1.0 scenario
			MinVersion:   tls.VersionTLS10,
			MaxVersion:   tls.VersionTLS10,
			Certificates: []tls.Certificate{*cert},
			NextProtos:   []string{"http/1.1"},
		}
	case "nocipher.test":
		if cert == nil {
			return nil
		}
		return &tls.Config{ //nolint:gosec // G402: TLS 1.2 so the cipher list is the whole offer
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			Certificates: []tls.Certificate{*cert},
			NextProtos:   []string{"http/1.1"},
		}
	default:
		return nil
	}
}

func serveRaw(ctx context.Context, ln net.Listener, handle func(net.Conn)) {
	if ln == nil {
		return
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
}

// connectSettle lets the client's connect call return before the reset.
// On macOS a reset that arrives sooner fails the connect itself.
const connectSettle = 50 * time.Millisecond

func resetAfterConnect(conn net.Conn) {
	time.Sleep(connectSettle)
	resetNow(conn)
}

func resetNow(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = conn.Close()
}

func resetAfterRead(conn net.Conn) {
	buf := make([]byte, 512)
	_, _ = conn.Read(buf)
	resetNow(conn)
}

func stallConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		close(done)
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
}

func writeAlert(conn net.Conn) {
	replyAndClose(conn, []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a})
}

func writePlainHTTP(conn net.Conn) {
	replyAndClose(conn, []byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n"))
}

// replyAndClose answers the client hello and reads until the client hangs up.
// Closing with unread bytes sends a reset, and Windows then drops the reply.
func replyAndClose(conn net.Conn, reply []byte) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	_, _ = conn.Read(buf)
	_, _ = conn.Write(reply)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, conn)
}
