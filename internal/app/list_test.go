package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/dns"
	"github.com/dhunganapradeep/netdiag/internal/target"
)

func statusServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/503" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func runList(t *testing.T, list string, args ...string) (string, string, int) {
	t.Helper()
	ctor := constructors{stdin: strings.NewReader(list), newDNS: func(tgt target.Target, _ dns.SystemOptions) (*dns.Check, error) {
		return dns.New(tgt, nxResolver{}), nil
	}}
	return runBuffers(t, append([]string{"check", "--timeout", "5s", "--file", "-"}, args...), ctor)
}

func TestListHuman(t *testing.T) {
	t.Parallel()
	base := statusServer(t)
	stdout, stderr, code := runList(t, "\ufeff"+base+"/a\r\n\n  # note\n"+base+"/503\nhttp://nx.example/\n")
	want := "NETDIAG - URL List\n" +
		"[PASS] " + base + "/a\n" +
		"[WARN] " + base + "/503\n" +
		"       http.status_503: "
	if code != ExitFailure || stderr != "" || !strings.HasPrefix(stdout, want) {
		t.Fatalf("exit %d\n%s\n%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "[FAIL] http://nx.example/\n       dns.nxdomain: the name does not exist") ||
		!strings.HasSuffix(stdout, "From this host, of 3 URLs, 1 failed and 1 warned.\n") {
		t.Fatal(stdout)
	}
	verbose, _, _ := runList(t, base+"/a\n"+base+"/b\n", "-v", "--insecure")
	if strings.Count(verbose, "NETDIAG - Diagnostic Report") != 2 || strings.Count(verbose, "WARNING: --insecure") != 2 {
		t.Fatal(verbose)
	}
}

func TestListExitCodes(t *testing.T) {
	t.Parallel()
	base := statusServer(t)
	for list, want := range map[string]int{
		base + "/a\n" + base + "/b":   ExitOK,
		base + "/503\n" + base + "/a": ExitWarning,
	} {
		if _, stderr, code := runList(t, list); code != want || stderr != "" {
			t.Errorf("%q: exit %d, want %d (%s)", list, code, want, stderr)
		}
	}
	if got := worstCode([]int{ExitInterrupted, ExitWarning}); got != ExitInterrupted {
		t.Errorf("interrupt and warning: %d", got)
	}
	if got := worstCode([]int{ExitFailure, ExitInterrupted}); got != ExitFailure {
		t.Errorf("failure and interrupt: %d", got)
	}
}

// Every line is one document, in file order, whatever order the checks finish in.
func TestListJSONOrder(t *testing.T) {
	t.Parallel()
	var active, peak atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		if r.URL.Path == "/0" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		if r.URL.Path == "/9" {
			close(release)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	var list strings.Builder
	for i := range 10 {
		list.WriteString(srv.URL + "/" + strconv.Itoa(i) + "\n")
	}
	stdout, stderr, code := runList(t, list.String(), "--json")
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if code != ExitOK || stderr != "" || len(lines) != 10 {
		t.Fatalf("exit %d, %d lines\n%s", code, len(lines), stderr)
	}
	for i, line := range lines {
		if doc := decodeJSONDoc(t, line); doc.Target.URL != srv.URL+"/"+strconv.Itoa(i) || doc.ExitCode != ExitOK {
			t.Fatalf("line %d: %s exit %d", i, doc.Target.URL, doc.ExitCode)
		}
	}
	if peak.Load() > listWorkers {
		t.Fatalf("%d checks at a time, want at most %d", peak.Load(), listWorkers)
	}
}

func TestListUsage(t *testing.T) {
	t.Parallel()
	secret := plainSecret()
	many := strings.Repeat("http://a.example/\n", maxListURLs+1)
	tests := []struct {
		name string
		list string
		args []string
		want string
	}{
		{"bad line", "http://a.example\n\nhttps://user:" + secret + "@/x\n", nil, "--file line 3: parse target: missing host"},
		{"empty", "# only a comment\n", nil, "--file has no URLs"},
		{"utf-16", "\xff\xfeh\x00", nil, "--file is UTF-16"},
		{"too many", many, nil, "--file has more than 1000 URLs"},
		{"line too long", "http://a.example/" + strings.Repeat("a", 70000), nil, "cannot read --file"},
		{"pretty", "http://a.example", []string{"--json", "--pretty"}, "--pretty cannot be used with --file"},
		{"with a url", "http://a.example", []string{"http://b.example"}, "--file and a URL argument"},
		{"family", "http://a.example\nhttp://[::1]/", []string{"--ipv4"}, "--file line 2: --ipv4 was set"},
		{"both families", "http://a.example", []string{"--ipv4", "--ipv6"}, "cannot be used together"},
		{"header to two hosts", "http://a.example\nhttp://b.example", []string{"-H", "Authorization: " + secret}, "line 2 differs from line 1"},
		{"header to two ports", "http://a.example\nhttp://a.example:81", []string{"-H", "Authorization: " + secret}, "line 2 differs from line 1"},
		{"header to two schemes", "http://a.example:443\nhttps://a.example", []string{"-H", "Authorization: " + secret}, "line 2 differs from line 1"},
		{"header to two addresses", "http://127.0.0.1\nhttp://127.0.0.2", []string{"-H", "Authorization: " + secret}, "line 2 differs from line 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stdout, stderr, code := runList(t, tt.list, tt.args...)
			if code != ExitUsage || stdout != "" || !strings.Contains(stderr, tt.want) || strings.Contains(stderr, secret) {
				t.Fatalf("exit %d\nstdout %q\nstderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestListFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "urls.txt")
	if err := os.WriteFile(path, []byte(statusServer(t)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if stdout, stderr, code := runBuffers(t, []string{"check", "--file", path}, constructors{}); code != ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	secret := plainSecret()
	_, stderr, code := runBuffers(t, []string{"check", "--file", "https://user:" + secret + "@a.example"}, constructors{})
	if code != ExitUsage || !strings.Contains(stderr, "cannot read --file") || strings.Contains(stderr, secret) {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
}

func TestListCanary(t *testing.T) {
	t.Parallel()
	canary := githubToken()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", r.Header.Get("Authorization"))
		w.Header().Set("Server", canary)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	withUser := strings.Replace(srv.URL, "http://", "http://user:"+canary+"@", 1)
	list := srv.URL + "/a?token=" + canary + "\n" + withUser + "/b?code=" + canary + "\n"
	for _, extra := range [][]string{nil, {"-v"}, {"--json"}, {"--show-query"}, {"-v", "--show-query"}} {
		args := append([]string{"-H", "Authorization: Bearer " + canary}, extra...)
		stdout, stderr, code := runList(t, list, args...)
		if code != ExitWarning || !strings.Contains(stdout, "REDACTED") {
			t.Fatalf("%v: exit %d\n%s\n%s", extra, code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, canary) {
			t.Fatalf("%v leaked:\n%s\n%s", extra, stdout, stderr)
		}
	}
}

// A cancelled list reports every URL and does not dial the ones that had not started.
func TestListInterrupt(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	full := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == listWorkers {
			close(full)
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	ctor := constructors{
		stdin: strings.NewReader(strings.Repeat(srv.URL+"\n", 3*listWorkers)),
		notify: func(parent context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(parent)
			go func() {
				select {
				case <-full:
				case <-time.After(5 * time.Second):
				}
				cancel()
			}()
			return ctx, cancel
		},
	}
	stdout, stderr, code := runBuffers(t, []string{"check", "--timeout", "15s", "--file", "-"}, ctor)
	if code != ExitInterrupted || stderr != "" || strings.Count(stdout, "[SKIP] ") != 3*listWorkers {
		t.Fatalf("exit %d\n%s\n%s", code, stderr, stdout)
	}
	if hits.Load() != listWorkers {
		t.Fatalf("%d requests, want %d", hits.Load(), listWorkers)
	}
}

type brokenWriter struct {
	mu   sync.Mutex
	left int
}

func (w *brokenWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.left == 0 {
		return 0, errors.New("closed")
	}
	w.left--
	return len(p), nil
}

// A closed pipe stops the run. It must not check the rest of the list first.
func TestListBrokenPipe(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if hits.Add(1) > 1 {
			<-r.Context().Done()
		}
	}))
	t.Cleanup(srv.Close)
	ctor := constructors{route: stubRoute, stdin: strings.NewReader(strings.Repeat(srv.URL+"\n", 20))}
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"check", "--timeout", "60s", "--overall-timeout", "60s", "--file", "-"}, &brokenWriter{}, io.Discard, ctor)
	}()
	select {
	case code := <-done:
		if code != ExitFailure {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run did not stop")
	}
}
