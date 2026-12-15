package testserver

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestInstallDropCommands(t *testing.T) {
	t.Parallel()
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if args[0] == "-C" {
			return []byte("Bad rule"), errors.New("exit status 1")
		}
		return nil, nil
	}
	if err := installDrop(context.Background(), run, "iptables", "5353"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"iptables -N NETDIAG",
		"iptables -C INPUT -j NETDIAG",
		"iptables -I INPUT 1 -j NETDIAG",
		"iptables -A NETDIAG -p tcp --dport 5353 -j DROP",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls\n%s", strings.Join(calls, "\n"))
	}
}

func TestInstallDropChainExists(t *testing.T) {
	t.Parallel()
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[0] == "-N" {
			return []byte("Chain already exists."), errors.New("exit status 1")
		}
		if args[0] == "-C" {
			return nil, nil
		}
		return nil, nil
	}
	if err := installDrop(context.Background(), run, "iptables", "9"); err != nil {
		t.Fatal(err)
	}
}

func TestInstallDropFailureCleansUp(t *testing.T) {
	t.Parallel()
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if args[0] == "-A" {
			return []byte("Permission denied\n"), errors.New("exit status 4")
		}
		if args[0] == "-C" {
			return []byte("missing"), errors.New("exit status 1")
		}
		return nil, nil
	}
	err := installDrop(context.Background(), run, "iptables", "9")
	if err == nil || strings.Contains(err.Error(), "\n") || strings.Contains(err.Error(), "\t") {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "iptables -X NETDIAG") {
		t.Fatalf("cleanup missing: %s", calls)
	}
}

func TestPacketDropUsesBoundPort(t *testing.T) {
	t.Parallel()
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "-C" {
			return []byte("missing"), errors.New("exit status 1")
		}
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Start(ctx, Options{
		PacketDrop:   true,
		AdvertiseIP6: "::1",
		ruleExec:     run,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	drop := scenarioByName(t, srv, "tcp-drop")
	if drop.SkipReason() != "" {
		t.Fatal(drop.SkipReason())
	}
	u, err := url.Parse(drop.URL)
	if err != nil {
		t.Fatal(err)
	}
	needle := "iptables -A NETDIAG -p tcp --dport " + u.Port() + " -j DROP"
	if !strings.Contains(strings.Join(calls, "\n"), needle) {
		t.Fatalf("missing %s in\n%s", needle, strings.Join(calls, "\n"))
	}
	v6 := scenarioByName(t, srv, "tcp-v6-blackhole")
	if v6.SkipReason() != "" {
		if !strings.Contains(v6.SkipReason(), "IPv6 drop rule was not applied") {
			t.Fatal(v6.SkipReason())
		}
		return
	}
	raw := query(t, "v6blackhole.test", dnsmessage.TypeAAAA)
	var msg dnsmessage.Message
	if err := msg.Unpack(exchange(t, srv.DNSAddr(), raw)); err != nil {
		t.Fatal(err)
	}
	if len(msg.Answers) != 1 {
		t.Fatalf("answers %d", len(msg.Answers))
	}
	aaaa, ok := msg.Answers[0].Body.(*dnsmessage.AAAAResource)
	if !ok || net.IP(aaaa.AAAA[:]).String() != "::1" {
		t.Fatalf("AAAA %v", msg.Answers[0].Body)
	}
}

func TestPacketDropFailureSkips(t *testing.T) {
	t.Parallel()
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Operation not permitted"), errors.New("exit status 4")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := Start(ctx, Options{PacketDrop: true, ruleExec: run})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	drop := scenarioByName(t, srv, "tcp-drop")
	if !strings.Contains(drop.SkipReason(), "iptables DROP was not applied") {
		t.Fatal(drop.SkipReason())
	}
	if strings.ContainsAny(drop.SkipReason(), "\t\n") {
		t.Fatalf("skip reason %q", drop.SkipReason())
	}
}
