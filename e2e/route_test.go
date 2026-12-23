package e2e

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dhunganapradeep/netdiag/internal/app"
	"github.com/dhunganapradeep/netdiag/internal/report"
)

func TestNoLocalIPv6(t *testing.T) {
	t.Parallel()
	t.Run("literal", func(t *testing.T) {
		t.Parallel()
		stdout, stderr, code := runProbe(t, false, "https://[2001:db8::10]/")
		if code != app.ExitFailure || stderr != "" {
			t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
		}
		doc := decode(t, stdout)
		assertNoRouteFail(t, doc, "2001:db8::10")
	})
	t.Run("dual stack connects on ipv4", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(srv.Close)
		_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		dnsAddr := serveDNS(t, net.ParseIP("127.0.0.1"), net.ParseIP("2001:db8::50"))
		stdout, stderr, code := runProbe(t, false,
			"--dns-server", dnsAddr,
			"http://dual.example:"+port+"/health",
		)
		if code != app.ExitOK || stderr != "" {
			t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
		}
		doc := decode(t, stdout)
		if doc.Host.IPv6Route || doc.Status != "PASS" || doc.Diagnosis.Code != "ok" {
			t.Fatalf("route %v status %s code %s", doc.Host.IPv6Route, doc.Status, doc.Diagnosis.Code)
		}
		tcpPhase := phaseNamed(t, doc, "tcp")
		if tcpPhase.Status != "PASS" || tcpPhase.Code != "tcp.ok" {
			t.Fatalf("tcp %s %s %q", tcpPhase.Status, tcpPhase.Code, tcpPhase.Summary)
		}
		if !strings.Contains(tcpPhase.Summary, "2001:db8::50") || !strings.Contains(tcpPhase.Summary, "not tried") {
			t.Fatalf("summary %q", tcpPhase.Summary)
		}
		if !hasObs(doc, "obs.no_local_ipv6") {
			t.Fatalf("observations %#v", doc.Diagnosis.Observations)
		}
		det, ok := tcpPhase.Details.(report.TCPDetails)
		if !ok || len(det.NotTried) != 1 || det.NotTried[0] != "2001:db8::50" {
			t.Fatalf("not tried %#v", tcpPhase.Details)
		}
	})
	t.Run("aaaa only", func(t *testing.T) {
		t.Parallel()
		dnsAddr := serveDNS(t, nil, net.ParseIP("2001:db8::60"))
		stdout, stderr, code := runProbe(t, false,
			"--dns-server", dnsAddr,
			"https://v6only.example/health",
		)
		if code != app.ExitFailure || stderr != "" {
			t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
		}
		assertNoRouteFail(t, decode(t, stdout), "2001:db8::60")
	})
}

func runProbe(t *testing.T, route bool, args ...string) (string, string, int) {
	t.Helper()
	full := []string{"check", "--json", "--no-color", "--timeout", "2s", "--overall-timeout", "5s"}
	full = append(full, args...)
	var stdout, stderr strings.Builder
	code := app.RunWithProbe(full, &stdout, &stderr, func(context.Context) bool { return route })
	return stdout.String(), stderr.String(), code
}

func assertNoRouteFail(t *testing.T, doc report.Document, ip string) {
	t.Helper()
	if doc.Host.IPv6Route || doc.Diagnosis.Code != "tcp.no_local_ipv6" {
		t.Fatalf("route %v code %s\n%s", doc.Host.IPv6Route, doc.Diagnosis.Code, doc.Diagnosis.Primary)
	}
	if !strings.Contains(doc.Diagnosis.Primary, "this machine, not the server") {
		t.Fatalf("primary %q", doc.Diagnosis.Primary)
	}
	tcpPhase := phaseNamed(t, doc, "tcp")
	if tcpPhase.Status != "FAIL" || tcpPhase.Code != "tcp.no_local_ipv6" || !strings.Contains(tcpPhase.Summary, ip) {
		t.Fatalf("tcp %s %s %q", tcpPhase.Status, tcpPhase.Code, tcpPhase.Summary)
	}
	if phaseNamed(t, doc, "tls").Status != "SKIP" || phaseNamed(t, doc, "http").Status != "SKIP" {
		t.Fatal("dependents ran")
	}
	if len(doc.Diagnosis.Observations) != 0 {
		t.Fatalf("observations %#v", doc.Diagnosis.Observations)
	}
}

func phaseNamed(t *testing.T, doc report.Document, name string) report.Phase {
	t.Helper()
	for _, phase := range doc.Phases {
		if phase.Name == name {
			return phase
		}
	}
	t.Fatalf("missing %s", name)
	return report.Phase{}
}

func hasObs(doc report.Document, code string) bool {
	for _, obs := range doc.Diagnosis.Observations {
		if obs.Code == code {
			return true
		}
	}
	return false
}

func serveDNS(t *testing.T, v4, v6 net.IP) string {
	t.Helper()
	return serveAddrs(t, []net.IP{v4}, []net.IP{v6})
}

// serveAddrs answers every A query with v4 and every AAAA query with v6.
func serveAddrs(t *testing.T, v4, v6 []net.IP) string {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := dnsReply(buf[:n], v4, v6)
			if resp == nil {
				continue
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func dnsReply(raw []byte, v4, v6 []net.IP) []byte {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil || len(msg.Questions) != 1 {
		return nil
	}
	q := msg.Questions[0]
	var answers []dnsmessage.Resource
	switch q.Type {
	case dnsmessage.TypeA:
		for _, ip := range v4 {
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte(ip4)},
			})
		}
	case dnsmessage.TypeAAAA:
		for _, ip := range v6 {
			if ip.To16() == nil || ip.To4() != nil {
				continue
			}
			answers = append(answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AAAAResource{AAAA: [16]byte(ip.To16())},
			})
		}
	}
	out := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: msg.ID, Response: true, Authoritative: true, RecursionAvailable: true,
			RCode: dnsmessage.RCodeSuccess,
		},
		Questions: msg.Questions,
		Answers:   answers,
	}
	packed, err := out.Pack()
	if err != nil {
		return nil
	}
	return packed
}
