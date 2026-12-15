package report_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/tcp"
	"github.com/dhunganapradeep/netdiag/internal/tlsdiag"
)

func TestCodesGolden(t *testing.T) {
	t.Parallel()
	live := liveCodes(t)
	var got []string
	for code := range live {
		got = append(got, code)
	}
	sort.Strings(got)
	body := strings.Join(got, "\n") + "\n"
	path := filepath.Join("..", "..", "docs", "schema", "codes.v1.txt")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes, err := os.ReadFile(path) //nolint:gosec // G304 golden path is fixed
	if err != nil {
		t.Fatalf("read golden: %v\n--- live ---\n%s", err, body)
	}
	if string(wantBytes) != body {
		t.Fatalf("code list drifted\n--- live ---\n%s\n--- golden ---\n%s", body, wantBytes)
	}
}

func liveCodes(t *testing.T) map[string]struct{} {
	t.Helper()
	set := map[string]struct{}{}
	add := func(codes ...string) {
		for _, code := range codes {
			if code != "" {
				set[code] = struct{}{}
			}
		}
	}
	add(diagnose.Codes()...)
	add(diagnose.ObservationCodes()...)
	add(tcpResultCodes()...)
	add(tlsResultCodes()...)
	add(scanCodeLiterals(t)...)
	return set
}

func tcpResultCodes() []string {
	out := []string{"tcp.ok", "tcp.both", "tcp.no_address", "tcp.failed", "tcp.skipped"}
	outcomes := []string{
		tcp.OutcomeTimeout,
		tcp.OutcomeRefused,
		tcp.OutcomeNetworkUnreachable,
		tcp.OutcomeHostUnreachable,
		tcp.OutcomeNoResponse,
		tcp.OutcomeOther,
	}
	for _, outcome := range outcomes {
		out = append(out,
			"tcp."+outcome,
			"tcp."+tcp.FamilyV4+"_"+outcome,
			"tcp."+tcp.FamilyV6+"_"+outcome,
		)
	}
	return out
}

func tlsResultCodes() []string {
	classes := []string{
		tlsdiag.ClassValid,
		tlsdiag.ClassExpiring,
		tlsdiag.ClassLegacy,
		tlsdiag.ClassExpired,
		tlsdiag.ClassNotYetValid,
		tlsdiag.ClassHostname,
		tlsdiag.ClassSelfSigned,
		tlsdiag.ClassUntrusted,
		tlsdiag.ClassIncomplete,
		tlsdiag.ClassNoTrust,
		tlsdiag.ClassPlainHTTP,
		tlsdiag.ClassProtocol,
		tlsdiag.ClassNoCipher,
		tlsdiag.ClassAlert,
		tlsdiag.ClassClosed,
		tlsdiag.ClassTimeout,
		tlsdiag.ClassNoCert,
		tlsdiag.ClassOther,
	}
	out := []string{"tls.skipped", "tls.failed"}
	for _, class := range classes {
		out = append(out, "tls."+class)
	}
	return out
}

var (
	quotedString = regexp.MustCompile(`"([^"\\]|\\.)*"`)
	codeLiteral  = regexp.MustCompile(`^(?:ok|run\.[a-z0-9_]+|(?:dns|tcp|tls|http|obs)\.[a-z0-9_]+)$`)
)

func scanCodeLiterals(t *testing.T) []string {
	t.Helper()
	root := filepath.Join("..", "..")
	var found []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == ".tools" || base == "testdata" || base == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, err := os.ReadFile(path) //nolint:gosec // G304 walk stays inside the module
		if err != nil {
			return err
		}
		for _, match := range quotedString.FindAll(body, -1) {
			text, err := strconv.Unquote(string(match))
			if err != nil {
				continue
			}
			// Prefixes such as "tcp.v4_" are match stems, not codes.
			if codeLiteral.MatchString(text) && !strings.HasSuffix(text, "_") {
				found = append(found, text)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}
