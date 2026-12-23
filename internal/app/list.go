package app

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"

	"github.com/dhunganapradeep/netdiag/internal/check"
	"github.com/dhunganapradeep/netdiag/internal/diagnose"
	"github.com/dhunganapradeep/netdiag/internal/report"
	"github.com/dhunganapradeep/netdiag/internal/target"
)

const (
	// maxListURLs bounds a list, so a wrong file is not dialed line by line.
	maxListURLs = 1000
	// listWorkers is how many URLs are checked at a time.
	listWorkers = 4
	utf8BOM     = "\xef\xbb\xbf"
)

// listItem is one URL and the line it came from.
type listItem struct {
	line int
	url  string
	tgt  target.Target
}

// readList loads and validates every URL before any of them is checked.
// Errors carry a line number and never the line, which may hold a credential.
func readList(path string, stdin io.Reader, ipv4, ipv6 bool) ([]listItem, error) {
	src := stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 -- the path is the user's own argument.
		if err != nil {
			return nil, listReadError(err)
		}
		defer func() { _ = f.Close() }()
		src = f
	}
	var items []listItem
	scan := bufio.NewScanner(src)
	for line := 1; scan.Scan(); line++ {
		raw := scan.Bytes()
		if line == 1 && (bytes.HasPrefix(raw, []byte{0xff, 0xfe}) || bytes.HasPrefix(raw, []byte{0xfe, 0xff})) {
			return nil, errors.New("--file is UTF-16; save it as UTF-8")
		}
		text := string(raw)
		if line == 1 {
			text = strings.TrimPrefix(text, utf8BOM)
		}
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		tgt, err := target.Parse(text)
		if err != nil {
			return nil, fmt.Errorf("--file line %d: %w", line, err)
		}
		if _, err := onlyFamily(ipv4, ipv6, tgt); err != nil {
			return nil, fmt.Errorf("--file line %d: %w", line, err)
		}
		if len(items) == maxListURLs {
			return nil, fmt.Errorf("--file has more than %d URLs", maxListURLs)
		}
		items = append(items, listItem{line: line, url: text, tgt: tgt})
	}
	if err := scan.Err(); err != nil {
		return nil, listReadError(err)
	}
	if len(items) == 0 {
		return nil, errors.New("--file has no URLs")
	}
	return items, nil
}

// listReadError drops the path. A URL passed to --file by mistake is a path here.
func listReadError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("cannot read --file: %w", err)
}

// oneOrigin reports the first URL that a shared request header must not reach.
func oneOrigin(items []listItem) error {
	first := items[0].tgt
	for _, item := range items[1:] {
		t := item.tgt
		if t.Scheme != first.Scheme || t.Port != first.Port || t.ASCIIHost != first.ASCIIHost ||
			!t.IP.Equal(first.IP) || t.Zone != first.Zone {
			return fmt.Errorf("-H with --file requires one scheme, host, and port; line %d differs from line %d", item.line, items[0].line)
		}
	}
	return nil
}

// executeList checks every item and prints the results in file order.
func executeList(parent context.Context, cfg config, items []listItem, stdout, stderr io.Writer, ctor constructors) int {
	ctor = ctor.withDefaults()
	ctx, stop := ctor.notify(parent)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)

	type answer struct {
		run runResult
		err error
	}
	answers := make([]chan answer, len(items))
	for i := range answers {
		answers[i] = make(chan answer, 1)
	}
	next := make(chan int, len(items))
	for i := range items {
		next <- i
	}
	close(next)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	for range min(listWorkers, len(items)) {
		wg.Go(func() {
			for i := range next {
				one := cfg
				one.target = items[i].url
				run, err := ctor.checkOne(ctx, one, items[i].tgt)
				answers[i] <- answer{run: run, err: err}
			}
		})
	}

	opts := humanOptions(cfg, stdout)
	if !cfg.asJSON {
		if err := report.WriteListHeader(stdout, cfg.insecure && !cfg.verbose, cfg.showQuery && !cfg.verbose); err != nil {
			return ExitFailure
		}
	}
	codes := make([]int, 0, len(items))
	outcomes := make([]diagnose.Outcome, 0, len(items))
	for i := range items {
		got := <-answers[i]
		if got.err != nil {
			_ = writeLine(stderr, got.err.Error())
			return ExitFailure
		}
		if cfg.asJSON {
			if !writeJSON(stdout, stderr, got.run, cfg, ctor.now()) {
				return ExitFailure
			}
		} else if err := report.WriteListItem(stdout, got.run.rep, got.run.diag, got.run.status(), opts); err != nil {
			return ExitFailure
		}
		codes = append(codes, got.run.code)
		outcomes = append(outcomes, diagnose.Outcome{
			Host:   strings.ToLower(items[i].tgt.Host),
			Status: got.run.status(),
			Code:   got.run.diag.Code,
		})
	}
	if !cfg.asJSON {
		if err := report.WriteComparison(stdout, diagnose.Compare(outcomes), opts); err != nil {
			return ExitFailure
		}
	}
	return worstCode(codes)
}

// status is the whole check as one row. A cancelled check with no failure is SKIP.
func (r runResult) status() check.Status {
	switch r.code {
	case ExitOK:
		return check.StatusPass
	case ExitWarning:
		return check.StatusWarn
	case ExitInterrupted:
		return check.StatusSkip
	default:
		return check.StatusFail
	}
}

// worstCode orders codes as exitCode does: failure, interrupt, warning, ok.
func worstCode(codes []int) int {
	rank := map[int]int{ExitOK: 0, ExitWarning: 1, ExitInterrupted: 2, ExitFailure: 3}
	worst := ExitOK
	for _, code := range codes {
		if rank[code] > rank[worst] {
			worst = code
		}
	}
	return worst
}
