package e2e

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/app"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/testserver"
)

func plainServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func okHandler(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

// The server listens on 127.0.0.1 only. The other address fails in a way that
// depends on the operating system, so only the code and the address are fixed.
func TestOneDeadAddress(t *testing.T) {
	t.Parallel()
	port := plainServer(t, okHandler)
	dnsAddr := serveAddrs(t, []net.IP{net.IPv4(127, 0, 0, 2), net.IPv4(127, 0, 0, 1)}, nil)
	stdout, stderr, code := runProbe(t, true, "--dns-server", dnsAddr, "http://pair.example:"+port+"/")
	if code != app.ExitWarning || stderr != "" {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
	}
	doc := decode(t, stdout)
	if doc.Diagnosis.Code != "tcp.partial" || !strings.Contains(doc.Diagnosis.Primary, "1 of 2 addresses did not complete a TCP handshake: 127.0.0.2 (") {
		t.Fatalf("%s %q", doc.Diagnosis.Code, doc.Diagnosis.Primary)
	}
	det, ok := phaseNamed(t, doc, "tcp").Details.(report.TCPDetails)
	if !ok || det.WinnerAddress != "127.0.0.1:"+port || len(det.Attempts) != 2 {
		t.Fatalf("%+v", det)
	}
	if phaseNamed(t, doc, "http").Status != "PASS" {
		t.Fatal("http did not run over the good address")
	}
}

func TestFamilyFlags(t *testing.T) {
	t.Parallel()
	port := plainServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/leave" {
			http.Redirect(w, r, "http://[::1]:1/", http.StatusFound)
			return
		}
		okHandler(w, r)
	})
	dual := serveAddrs(t, []net.IP{net.IPv4(127, 0, 0, 1)}, []net.IP{net.ParseIP("::1")})
	onlyV4 := serveAddrs(t, []net.IP{net.IPv4(127, 0, 0, 1)}, nil)
	tests := []struct {
		name string
		args []string
		exit int
		code string
		text string
	}{
		{"ipv4 skips the dead family", []string{"--ipv4", "--dns-server", dual, "http://dual.example:" + port + "/"}, app.ExitOK, "ok", ""},
		{"ipv6 without an address", []string{"--ipv6", "--dns-server", onlyV4, "http://v4.example:" + port + "/"}, app.ExitFailure, "tcp.no_address", "--ipv6 was set"},
		{"redirect stays on the family", []string{"--ipv4", "--dns-server", dual, "http://dual.example:" + port + "/leave"}, app.ExitFailure, "http.failed", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code := runProbe(t, true, tt.args...)
			if code != tt.exit || stderr != "" {
				t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
			}
			doc := decode(t, stdout)
			if doc.Diagnosis.Code != tt.code || !strings.Contains(doc.Diagnosis.Primary, tt.text) {
				t.Fatalf("%s %q", doc.Diagnosis.Code, doc.Diagnosis.Primary)
			}
			if want := "v" + tt.args[0][len(tt.args[0])-1:]; doc.Options.Family != want {
				t.Fatalf("family %q, want %s", doc.Options.Family, want)
			}
		})
	}
}

func TestAddressCertificates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := testserver.Start(ctx, testserver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	for _, sc := range srv.Scenarios() {
		if sc.Name != "tls-mixed-address" && sc.Name != "tls-cert-differs" {
			continue
		}
		t.Run(sc.Name, func(t *testing.T) {
			if reason := sc.SkipReason(); reason != "" {
				t.Skip(reason)
			}
			// The race winner varies. The result must not.
			for range 10 {
				stdout, _, code := runCheck(t, srv, sc, true)
				doc := decode(t, stdout)
				if code != sc.Exit || doc.Diagnosis.Code != sc.Diagnosis || !hasObs(doc, "obs.cert_differs") {
					t.Fatalf("exit %d code %s obs %v", code, doc.Diagnosis.Code, doc.Diagnosis.Observations)
				}
				det, ok := phaseNamed(t, doc, "tls").Details.(report.TLSDetails)
				if !ok || len(det.Addresses) != 2 {
					t.Fatalf("addresses %+v", det.Addresses)
				}
				if sc.Name == "tls-mixed-address" {
					if !strings.Contains(doc.Diagnosis.Primary, "::1 (certificate expired)") || !strings.HasPrefix(det.Address, "127.0.0.1:") {
						t.Fatalf("%q over %s", doc.Diagnosis.Primary, det.Address)
					}
				}
			}
		})
	}
}
