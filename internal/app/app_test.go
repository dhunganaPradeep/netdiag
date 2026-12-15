package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/check"
)

func TestRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	badCA := filepath.Join(dir, "bad.pem")
	emptyCA := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(badCA, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(emptyCA, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		args        []string
		wantCode    int
		wantStdout  string
		wantErr     string
		stderrEmpty bool
		stdoutEmpty bool
		forbid      []string
	}{
		{
			name:     "no args",
			wantCode: ExitUsage,
			wantErr:  "usage: netdiag",
		},
		{
			name:        "version",
			args:        []string{"version"},
			wantCode:    ExitOK,
			wantStdout:  "netdiag " + Version + "\n",
			stderrEmpty: true,
		},
		{
			name:        "version flag",
			args:        []string{"--version"},
			wantCode:    ExitOK,
			wantStdout:  "netdiag " + Version + "\n",
			stderrEmpty: true,
		},
		{
			name:     "version extra arg",
			args:     []string{"version", "extra"},
			wantCode: ExitUsage,
			wantErr:  "usage: netdiag",
		},
		{
			name:       "help",
			args:       []string{"help"},
			wantCode:   ExitOK,
			wantStdout: usageText,
		},
		{
			name:     "unknown command",
			args:     []string{"trace"},
			wantCode: ExitUsage,
			wantErr:  `unknown command "trace"`,
		},
		{
			name:     "check without url",
			args:     []string{"check"},
			wantCode: ExitUsage,
			wantErr:  "usage: netdiag",
		},
		{
			name:     "check empty url",
			args:     []string{"check", ""},
			wantCode: ExitUsage,
			wantErr:  "usage: netdiag",
		},
		{
			name: "check json bad scheme writes nothing",
			args: []string{
				"check",
				"--json",
				"--insecure",
				"ftp://user:secret@files.example/a?token=secret",
			},
			wantCode:    ExitUsage,
			wantErr:     `unsupported scheme "ftp"`,
			stdoutEmpty: true,
			forbid:      []string{"secret"},
		},
		{
			name:        "check pretty without json",
			args:        []string{"check", "--pretty", "https://api.example.com"},
			wantCode:    ExitUsage,
			wantErr:     "--pretty requires --json",
			stdoutEmpty: true,
			forbid:      []string{"api.example.com"},
		},
		{
			name:     "check bad cacert hides file body",
			args:     []string{"check", "--cacert", badCA, "https://user:s3cret@api.example.com/?token=s3cret"}, //nolint:gosec // G101 fixture must not leak into output
			wantCode: ExitUsage,
			wantErr:  "cacert: no certificates",
			forbid:   []string{"s3cret"},
		},
		{
			name:     "check empty cacert",
			args:     []string{"check", "--cacert", emptyCA, "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "cacert: no certificates",
		},
		{
			name:     "check missing cacert",
			args:     []string{"check", "--cacert", filepath.Join(dir, "missing.pem"), "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "cacert:",
		},
		{
			name:     "check bad dns server",
			args:     []string{"check", "--dns-server", "resolver.example", "https://user:s3cret@api.example.com/?token=s3cret"}, //nolint:gosec // G101 fixture must not leak into output
			wantCode: ExitUsage,
			wantErr:  "invalid dns server",
			forbid:   []string{"s3cret"},
		},
		{
			name:        "check json without url",
			args:        []string{"check", "--json"},
			wantCode:    ExitUsage,
			wantErr:     "usage: netdiag",
			stdoutEmpty: true,
		},
		{
			name:     "check bad scheme hides userinfo",
			args:     []string{"check", "ftp://user:s3cret@files.example/a?token=s3cret"}, //nolint:gosec // G101 fixture must not leak into output
			wantCode: ExitUsage,
			wantErr:  `unsupported scheme "ftp"`,
			forbid:   []string{"s3cret"},
		},
		{
			name:     "check two urls",
			args:     []string{"check", "https://a.example", "https://b.example"},
			wantCode: ExitUsage,
			wantErr:  "usage: netdiag",
		},
		{
			name:     "check unknown flag",
			args:     []string{"check", "--nope", "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "flag provided but not defined",
		},
		{
			name:     "check bad timeout",
			args:     []string{"check", "--timeout", "nope", "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "invalid value",
		},
		{
			name:     "check help",
			args:     []string{"check", "--help"},
			wantCode: ExitOK,
			wantErr:  "usage: netdiag",
		},
		{
			name: "check http flags do not echo secrets",
			args: []string{
				"check",
				"--method", "HEAD",
				"--max-redirects", "0",
				"--no-follow",
				"-H", "Authorization: Bearer s3cret",
				"--header", "X-Test: yes",
				"ftp://user:s3cret@files.example/a?token=s3cret",
			},
			wantCode:    ExitUsage,
			wantErr:     `unsupported scheme "ftp"`,
			stdoutEmpty: true,
			forbid:      []string{"s3cret"},
		},
		{
			name:     "check bad method hides value",
			args:     []string{"check", "--method", "s3cret", "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "invalid method",
			forbid:   []string{"s3cret"},
		},
		{
			name:     "check bad header hides value",
			args:     []string{"check", "-H", "Bearer s3cret", "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "invalid header",
			forbid:   []string{"s3cret"},
		},
		{
			name:     "check negative max redirects",
			args:     []string{"check", "--max-redirects", "-1", "https://api.example.com"},
			wantCode: ExitUsage,
			wantErr:  "invalid max-redirects",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			got := Run(tt.args, &stdout, &stderr)
			if got != tt.wantCode {
				t.Fatalf("exit %d, want %d\nstdout: %q\nstderr: %q", got, tt.wantCode, stdout.String(), stderr.String())
			}
			if tt.wantStdout != "" && stdout.String() != tt.wantStdout {
				t.Fatalf("stdout %q, want %q", stdout.String(), tt.wantStdout)
			}
			if tt.wantErr != "" && !strings.Contains(stderr.String(), tt.wantErr) {
				t.Fatalf("stderr %q, want substring %q", stderr.String(), tt.wantErr)
			}
			if tt.stderrEmpty && stderr.Len() != 0 {
				t.Fatalf("stderr %q, want empty", stderr.String())
			}
			if tt.stdoutEmpty && stdout.Len() != 0 {
				t.Fatalf("stdout %q, want empty", stdout.String())
			}
			for _, secret := range tt.forbid {
				if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) {
					t.Fatalf("output contains %q\nstdout: %q\nstderr: %q", secret, stdout.String(), stderr.String())
				}
			}
		})
	}
}

func TestCodeFromResults(t *testing.T) {
	t.Parallel()
	pass := check.Result{Name: "dns", Status: check.StatusPass}
	warn := check.Result{Name: "http", Status: check.StatusWarn}
	fail := check.Result{Name: "tcp", Status: check.StatusFail}
	skip := check.Result{Name: "tls", Status: check.StatusSkip}
	tests := []struct {
		name string
		in   []check.Result
		want int
	}{
		{name: "empty", want: ExitOK},
		{name: "pass", in: []check.Result{pass}, want: ExitOK},
		{name: "skip only", in: []check.Result{skip}, want: ExitOK},
		{name: "warn", in: []check.Result{pass, warn}, want: ExitWarning},
		{name: "fail beats warn", in: []check.Result{warn, fail, skip}, want: ExitFailure},
		{name: "unknown status", in: []check.Result{{Name: "dns", Status: "MAYBE"}}, want: ExitFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := CodeFromResults(tt.in); got != tt.want {
				t.Fatalf("CodeFromResults() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestExitCodeTable(t *testing.T) {
	t.Parallel()
	pass := check.Result{Name: "dns", Status: check.StatusPass}
	warn := check.Result{Name: "tls", Status: check.StatusWarn}
	fail := check.Result{Name: "tcp", Status: check.StatusFail}
	skip := check.Result{Name: "http", Status: check.StatusSkip, Summary: "skipped: interrupted"}
	tests := []struct {
		name        string
		in          []check.Result
		interrupted bool
		want        int
	}{
		{name: "pass", in: []check.Result{pass, pass}, want: ExitOK},
		{name: "warn", in: []check.Result{pass, warn}, want: ExitWarning},
		{name: "fail", in: []check.Result{fail, skip}, want: ExitFailure},
		{name: "skip", in: []check.Result{skip, skip}, want: ExitOK},
		{name: "interrupt after pass", in: []check.Result{pass, skip}, interrupted: true, want: ExitInterrupted},
		{name: "interrupt after warn", in: []check.Result{warn, skip}, interrupted: true, want: ExitInterrupted},
		{name: "fail beats interrupt", in: []check.Result{fail, skip}, interrupted: true, want: ExitFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := exitCode(tt.in, tt.interrupted); got != tt.want {
				t.Fatalf("exitCode() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestColorEnabled(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		tty  bool
		flag bool
		goos string
		val  string
		set  bool
		want bool
	}{
		{name: "tty", tty: true, goos: "linux", want: true},
		{name: "pipe", tty: false, goos: "linux", want: false},
		{name: "no color env", tty: true, goos: "linux", val: "1", set: true, want: false},
		{name: "empty no color", tty: true, goos: "linux", set: true, want: true},
		{name: "flag", tty: true, flag: true, goos: "linux", want: false},
		{name: "windows", tty: true, goos: "windows", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := colorEnabled(tt.tty, tt.flag, tt.goos, tt.val, tt.set)
			if got != tt.want {
				t.Fatalf("colorEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}
