# Architecture

`netdiag check <url>` is one static binary. It runs DNS, then TCP, then TLS, then HTTP, and prints one report. A failed step skips the steps that depend on it.

## Packages

| Path | Role |
| --- | --- |
| `cmd/netdiag` | `main`. Calls `app.Run` and exits with its code. |
| `internal/app` | Subcommands, flags, exit codes. |
| `internal/check` | `Check` interface and `Result`. |
| `internal/dns` | A and AAAA lookup. |
| `internal/tcp` | Dial every address, keep the winner, and hand the rest to TLS. |
| `internal/tlsdiag` | Certificate, hostname, expiry. |
| `internal/httpdiag` | HTTP status class. |
| `internal/redirect` | Hop list for the HTTP result. Not its own row. |
| `internal/diagnose` | Pure function of `Facts` to a `Diagnosis`. |
| `internal/redact` | The only secret filter. Runs before any write. |
| `internal/report` | Human text and JSON schema version 1. |
| `internal/testserver` | Fault registry and `internal/testserver/cmd/netdiag-faults`. Loopback unless `--allow-nonlocal`. `--advertise-ip` is the address DNS answers with. Not linked into netdiag. |

The network packages take a resolver or dialer interface, and tests pass fakes. End-to-end coverage is `go test ./e2e` against the fault server, skipped under `-short`. The Docker demo is `make demo`. It is not part of `make check`. `BenchmarkLoopbackHTTPS` is one full loopback HTTPS check through `app.Run` (scenario `http-200`). On 2026-12-15, linux/amd64, Go 1.27.5, not under the race detector: 2.0 ms/op, 310 KB/op, 3293 allocs/op.

## One winning connection

```mermaid
flowchart LR
  main[cmd/netdiag] --> app[internal/app]
  app --> dns[dns]
  dns --> tcp[tcp]
  tcp --> tls[tlsdiag]
  tls --> http[httpdiag]
  http --> redirect[redirect]
  http --> diag[diagnose]
  diag --> redact[redact]
  redact --> report[report]
```

DNS queries A and AAAA concurrently and returns every address, with TTLs. TCP dials every address at the same time, up to 8 per family. The connection that finishes first wins, and IPv6 wins a tie. A global IPv6 address is not dialed when this host has no IPv6 route; that is reported as a fact about this machine, and a failed IPv6 dial is a warning only when a route exists. For https, the other connections stay open for TLS; for http they are closed. TLS handshakes every connection at the same time, with built-in verification off, then verifies the chain itself so a bad certificate still has a protocol, a cipher, and dates. The best result is the TLS row, and a worse address makes it a warning. The first HTTP hop takes that connection: the `*tls.Conn` for `https`, or the raw TCP socket for `http`. A later hop to the same origin reuses it while the server allows. A hop to another origin resolves and dials under the same resolver, CA bundle, and `--insecure` policy, and its timings stay on the hop list. TCP's duration is the winning dial. TLS's duration is the handshake the row describes. HTTP's time to first byte is the final hop. A TLS warning, including an `--insecure` downgrade, still runs HTTP.

## Output

Human text is the default. `--json` prints schema version 1. Both renderers accept only a `redact.Report` and a `diagnose.Diagnosis`. Exit codes are 0, 1, 2, 64, and 130.

`--file` runs the same pipeline once per URL, four at a time, and writes the results in file order. `diagnose.Compare` turns the outcomes into the closing sentences.

## Dependencies

There is no CLI framework. The one module outside the standard library is `golang.org/x/net`, for DNS messages and IDNA. `golang.org/x/text` comes in with IDNA. The binary does not trace routes.
