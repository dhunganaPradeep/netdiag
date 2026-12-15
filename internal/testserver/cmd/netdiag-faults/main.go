// Command netdiag-faults serves the fault registry used by the end-to-end tests and the demo.
// It is not part of the netdiag binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/dhunganapradeep/netdiag/internal/testserver"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("netdiag-faults", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1", "IP address to bind")
	allow := fs.Bool("allow-nonlocal", false, "allow a non-loopback bind address")
	advertise := fs.String("advertise-ip", "", "IPv4 address DNS answers with and the manifest publishes")
	advertise6 := fs.String("advertise-ip6", "", "IPv6 address for the broken-IPv6 scenario")
	dnsPort := fs.Int("dns-port", 0, "DNS port; 0 chooses an ephemeral port")
	packetDrop := fs.Bool("packet-drop", false, "install iptables DROP rules for the blackhole scenarios")
	caPath := fs.String("cacert", "", "where to write the PEM CA (default: a temp file)")
	manifestPath := fs.String("manifest", "", "also write the manifest to this path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "netdiag-faults does not take arguments")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := testserver.Start(ctx, testserver.Options{
		Addr:          *addr,
		AllowNonlocal: *allow,
		AdvertiseIP:   *advertise,
		AdvertiseIP6:  *advertise6,
		DNSPort:       *dnsPort,
		PacketDrop:    *packetDrop,
		CAPath:        *caPath,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	defer func() { _ = srv.Close() }()
	if *manifestPath != "" {
		if err := srv.WriteManifest(*manifestPath); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if err := srv.Manifest(stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	for _, sc := range srv.Scenarios() {
		if !sc.NeedsDrop && !sc.NeedsV6Drop {
			continue
		}
		if reason := sc.SkipReason(); reason != "" {
			_, _ = fmt.Fprintf(stderr, "skip %s: %s\n", sc.Name, reason)
		}
	}
	<-ctx.Done()
	return 0
}
