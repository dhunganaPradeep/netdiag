package testserver

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

// ruleExec runs one firewall command and returns its combined output.
type ruleExec func(context.Context, string, ...string) ([]byte, error)

const dropChain = "NETDIAG"

func realRuleExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204 iptables/ip6tables with arguments this process built
	return cmd.CombinedOutput()
}

func installDrop(ctx context.Context, run ruleExec, bin, port string) error {
	if err := ignoreExists(ctx, run, bin, "-N", dropChain); err != nil {
		return err
	}
	if _, err := run(ctx, bin, "-C", "INPUT", "-j", dropChain); err != nil {
		if err := callRule(ctx, run, bin, "-I", "INPUT", "1", "-j", dropChain); err != nil {
			removeDrop(ctx, run, bin)
			return err
		}
	}
	if err := callRule(ctx, run, bin, "-A", dropChain, "-p", "tcp", "--dport", port, "-j", "DROP"); err != nil {
		removeDrop(ctx, run, bin)
		return err
	}
	return nil
}

func removeDrop(ctx context.Context, run ruleExec, bin string) {
	_, _ = run(ctx, bin, "-D", "INPUT", "-j", dropChain)
	_, _ = run(ctx, bin, "-F", dropChain)
	_, _ = run(ctx, bin, "-X", dropChain)
}

func ignoreExists(ctx context.Context, run ruleExec, bin string, args ...string) error {
	out, err := run(ctx, bin, args...)
	if err == nil || bytes.Contains(bytes.ToLower(out), []byte("already exists")) {
		return nil
	}
	return ruleFailed(bin, args, out, err)
}

func callRule(ctx context.Context, run ruleExec, bin string, args ...string) error {
	out, err := run(ctx, bin, args...)
	if err == nil {
		return nil
	}
	return ruleFailed(bin, args, out, err)
}

func ruleFailed(bin string, args []string, out []byte, err error) error {
	msg := oneLineBytes(out)
	if msg == "" {
		return fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return fmt.Errorf("%s %s: %w (%s)", bin, strings.Join(args, " "), err, msg)
}

func oneLine(err error) string {
	if err == nil {
		return ""
	}
	return strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\n", " "), "\t", " ")
}

func oneLineBytes(b []byte) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(string(b), "\n", " "), "\t", " "))
}

func probeAddr(ctx context.Context, ip net.IP) error {
	ln, err := listen(ctx, net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		return err
	}
	if err := ln.Close(); err != nil {
		return fmt.Errorf("probe %s: %w", ip, err)
	}
	return nil
}

// installDrops applies the demo blackhole rules. A failure is a skip reason.
// Start still succeeds so the other scenarios keep running.
func (s *Server) installDrops(ctx context.Context, opt Options, adv6 net.IP, dropPort, v6Port int) (bool, string, bool, string, net.IP) {
	const (
		v4skip = "iptables DROP was not applied"
		v6skip = "IPv6 drop rule was not applied"
	)
	if !opt.PacketDrop {
		return false, v4skip, false, v6skip, nil
	}
	run := opt.ruleExec
	if run == nil {
		run = realRuleExec
	}
	dropOK := false
	dropReason := ""
	if err := installDrop(ctx, run, "iptables", strconv.Itoa(dropPort)); err != nil {
		dropReason = v4skip + ": " + oneLine(err)
	} else {
		dropOK = true
		s.stop(func() { removeDrop(context.Background(), run, "iptables") })
	}
	if adv6 == nil {
		return dropOK, dropReason, false, v6skip + ": no --advertise-ip6", nil
	}
	if err := probeAddr(ctx, adv6); err != nil {
		return dropOK, dropReason, false, v6skip + ": advertised address is not assigned", nil
	}
	if err := installDrop(ctx, run, "ip6tables", strconv.Itoa(v6Port)); err != nil {
		return dropOK, dropReason, false, v6skip + ": " + oneLine(err), nil
	}
	s.stop(func() { removeDrop(context.Background(), run, "ip6tables") })
	return dropOK, dropReason, true, "", adv6
}
