package e2e

import (
	"context"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/app"
	"github.com/dhunganapradeep/netdiag/internal/testserver"
)

func BenchmarkLoopbackHTTPS(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := testserver.Start(ctx, testserver.Options{})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	var sc testserver.Scenario
	found := false
	for _, item := range srv.Scenarios() {
		if item.Name == "http-200" {
			sc = item
			found = true
			break
		}
	}
	if !found {
		b.Fatal("http-200 scenario missing")
	}
	args := []string{
		"check",
		"--no-color",
		"--dns-server", srv.DNSAddr(),
		"--cacert", srv.CAPath(),
		"--timeout", sc.Timeout.String(),
		"--overall-timeout", "12s",
		sc.URL,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		var stdout, stderr silent
		if code := app.Run(args, &stdout, &stderr); code != 0 {
			b.Fatalf("exit %d", code)
		}
	}
}

// silent discards report bytes without allocating a buffer per write.
type silent struct{}

func (silent) Write(p []byte) (int, error) { return len(p), nil }
