//go:build unix

package app

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestRunInterruptSignal(t *testing.T) {
	entered := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(entered) })
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	done := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- Run([]string{"check", "--timeout", "15s", "--overall-timeout", "20s", srv.URL}, &stdout, &stderr)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not see the request")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != ExitInterrupted {
			t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "interrupted") {
			t.Fatalf("stdout:\n%s", stdout.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check did not return after SIGINT")
	}
}
