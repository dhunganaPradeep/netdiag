package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dhunganapradeep/netdiag/internal/app"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/testserver"
)

func TestMain(m *testing.M) {
	for _, key := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "no_proxy",
	} {
		_ = os.Unsetenv(key)
	}
	os.Exit(m.Run())
}

func TestFaultServerNotLinked(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "github.com/dhunganapradeep/netdiag/cmd/netdiag")
	cmd.Dir = moduleRoot(t)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "testserver") {
			t.Fatalf("netdiag links the fault server: %s", line)
		}
	}
}

func TestPlainHTTPSOneConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end fault matrix")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := testserver.Start(ctx, testserver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	var sc testserver.Scenario
	for _, item := range srv.Scenarios() {
		if item.Name == "http-200" {
			sc = item
			break
		}
	}
	if sc.Name == "" {
		t.Fatal("http-200 missing")
	}
	before := srv.HTTPSAccepts()
	stdout, stderr, code := runCheck(t, srv, sc, false)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d\nstderr: %s\nstdout: %s", code, stderr, stdout)
	}
	if got := srv.HTTPSAccepts() - before; got != 1 {
		t.Fatalf("https listener accepted %d connections, want 1", got)
	}
}

func TestFaultMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end fault matrix")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := testserver.Start(ctx, testserver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	docs := readDocs(t)
	scenarios := srv.Scenarios()
	if len(scenarios) == 0 {
		t.Fatal("no scenarios")
	}
	for _, sc := range scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			if reason := sc.SkipReason(); reason != "" {
				t.Skip(reason)
			}
			if sc.Timeout >= time.Second {
				t.Parallel()
			}
			if !strings.Contains(docs, "\n### "+sc.Diagnosis+"\n") {
				t.Errorf("docs/interpreting-failures.md has no section for %s", sc.Diagnosis)
			}
			humanOut, humanErr, humanCode := runCheck(t, srv, sc, false)
			assertRun(t, sc, humanCode, humanOut, humanErr, nil)
			assertText(t, sc, humanOut, humanErr)
			if golden, ok := goldenNames[sc.Name]; ok {
				compareGolden(t, golden, humanOut)
			}
			jsonOut, jsonErr, jsonCode := runCheck(t, srv, sc, true)
			doc := decode(t, jsonOut)
			assertRun(t, sc, jsonCode, jsonOut, jsonErr, &doc)
			assertText(t, sc, jsonOut, jsonErr)
			if strings.Contains(jsonOut, "_ms") {
				t.Error("json duration field still uses milliseconds")
			}
			if !strings.Contains(jsonOut, `"ipv6_route":`) {
				t.Error("json missing host.ipv6_route")
			}
		})
	}
}

var goldenNames = map[string]string{
	"http-200":     "http-200.golden",
	"dns-nxdomain": "dns-nxdomain.golden",
	"http-503":     "http-503.golden",
}

func runCheck(t *testing.T, srv *testserver.Server, sc testserver.Scenario, asJSON bool) (string, string, int) {
	t.Helper()
	args := []string{
		"check",
		"--no-color",
		"--dns-server", srv.DNSAddr(),
		"--cacert", srv.CAPath(),
		"--timeout", sc.Timeout.String(),
		"--overall-timeout", "12s",
	}
	if asJSON {
		args = append(args, "--json")
	}
	args = append(args, sc.Extra...)
	args = append(args, sc.URL)
	var stdout, stderr bytes.Buffer
	code := app.Run(args, &stdout, &stderr)
	return stdout.String(), stderr.String(), code
}

func assertRun(t *testing.T, sc testserver.Scenario, code int, stdout, stderr string, doc *report.Document) {
	t.Helper()
	if stderr != "" {
		t.Errorf("stderr: %s", stderr)
	}
	if code != sc.Exit {
		t.Errorf("exit %d, want %d\n%s", code, sc.Exit, stdout)
	}
	if doc == nil {
		return
	}
	if doc.ExitCode != sc.Exit {
		t.Errorf("json exit_code %d, want %d", doc.ExitCode, sc.Exit)
	}
	if doc.Diagnosis.Code != sc.Diagnosis {
		t.Errorf("diagnosis %s, want %s\n%s", doc.Diagnosis.Code, sc.Diagnosis, stdout)
	}
	wantStatus := map[int]string{0: "PASS", 1: "WARN", 2: "FAIL"}[sc.Exit]
	if doc.Status != wantStatus {
		t.Errorf("status %s, want %s", doc.Status, wantStatus)
	}
	if doc.Interrupted {
		t.Error("interrupted")
	}
	got := map[string]report.Phase{}
	for _, phase := range doc.Phases {
		got[phase.Name] = phase
		if phase.DurationUS < 0 {
			t.Errorf("%s duration_us %d", phase.Name, phase.DurationUS)
		}
	}
	checkPhase(t, got, "dns", sc.DNS)
	checkPhase(t, got, "tcp", sc.TCP)
	checkPhase(t, got, "tls", sc.TLS)
	checkPhase(t, got, "http", sc.HTTP)
	httpPhase, ok := got["http"]
	if !ok {
		t.Fatal("missing http phase")
	}
	details, _ := httpPhase.Details.(report.HTTPDetails)
	if sc.Hops > 0 && len(details.Hops) != sc.Hops {
		t.Errorf("hops %d, want %d", len(details.Hops), sc.Hops)
	}
	if sc.WantHeader != "" && !headerNamed(details, sc.WantHeader) {
		t.Errorf("missing header %s in %+v", sc.WantHeader, details.Headers)
	}
}

func checkPhase(t *testing.T, got map[string]report.Phase, name string, want testserver.PhaseExpect) {
	t.Helper()
	phase, ok := got[name]
	if !ok {
		t.Errorf("missing phase %s", name)
		return
	}
	if phase.Status != string(want.Status) || phase.Code != want.Code {
		t.Errorf("%s: got %s %s, want %s %s (%s)", name, phase.Status, phase.Code, want.Status, want.Code, phase.Summary)
	}
}

func assertText(t *testing.T, sc testserver.Scenario, stdout, stderr string) {
	t.Helper()
	blob := stdout + stderr
	if sc.Hostile {
		if hostile(blob) {
			t.Errorf("hostile bytes in output: %q", blob)
		}
		if !strings.Contains(blob, "edge") || !strings.Contains(blob, "box") {
			t.Errorf("sanitized server text missing: %q", blob)
		}
	}
	for _, canary := range sc.Canaries {
		if strings.Contains(blob, canary) {
			t.Errorf("canary %q leaked", canary)
		}
	}
	if len(sc.Canaries) > 0 && !strings.Contains(blob, "REDACTED") {
		t.Error("canary output did not show REDACTED")
	}
}

func headerNamed(d report.HTTPDetails, name string) bool {
	for _, h := range d.Headers {
		if strings.EqualFold(h.Name, name) && h.Value != "" {
			return true
		}
	}
	return false
}

func hostile(s string) bool {
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' {
			return true
		}
		if r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		switch r {
		case 0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
			0x2066, 0x2067, 0x2068, 0x2069:
			return true
		}
	}
	return false
}

func decode(t *testing.T, raw string) report.Document {
	t.Helper()
	var doc report.Document
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("json: %v\n%s", err, raw)
	}
	return doc
}

var (
	reMS   = regexp.MustCompile(`\(\d+ms\)`)
	reDays = regexp.MustCompile(`expires in \d+d`)
)

func normalizeReport(s string) string {
	s = reMS.ReplaceAllString(s, "(Xms)")
	s = reDays.ReplaceAllString(s, "expires in Nd")
	if i := strings.Index(s, "\nObservations:\n"); i >= 0 {
		s = s[:i+1]
	}
	return s
}

func compareGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "human", name)
	got = normalizeReport(got)
	if os.Getenv("NETDIAG_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // G304 golden name is one of three fixed files
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("golden %s\n got:\n%s\nwant:\n%s", name, got, want)
	}
}

func readDocs(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(moduleRoot(t), "docs", "interpreting-failures.md"))
	if err != nil {
		t.Fatal(err)
	}
	return "\n" + string(body)
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
