# netdiag

[![ci](https://github.com/dhunganaPradeep/netdiag/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dhunganaPradeep/netdiag/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Support engineers run `netdiag check <url>` when a customer says a host is down and the usual checks disagree. The tool walks DNS, TCP, TLS, and HTTP on this machine and prints where the attempt stopped, with a short diagnosis at the end. Each step is PASS, WARN, FAIL, or SKIP.

## Install

Go 1.27 or newer.

```bash
go install github.com/dhunganapradeep/netdiag/cmd/netdiag@latest
netdiag version
```

`go install` prints the module version. A release archive prints the tag, because the release build passes it in with `-ldflags`.

Release archives are attached to the GitHub release for a `v*` tag. The names are `netdiag_<tag>_<os>_<arch>.tar.gz`, or `.zip` on Windows, plus `SHA256SUMS`. Linux, macOS, and Windows are built for amd64 and arm64.

```bash
curl -fsSLO https://github.com/dhunganapradeep/netdiag/releases/download/v0.3.0/SHA256SUMS
curl -fsSLO https://github.com/dhunganapradeep/netdiag/releases/download/v0.3.0/netdiag_v0.3.0_linux_amd64.tar.gz
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf netdiag_v0.3.0_linux_amd64.tar.gz
```

The image is `ghcr.io/dhunganapradeep/netdiag:<tag>` for linux/amd64 and linux/arm64.

```bash
docker pull ghcr.io/dhunganapradeep/netdiag:v0.3.0
docker run --rm ghcr.io/dhunganapradeep/netdiag:v0.3.0 version
```

From a checkout:

```bash
make build
./netdiag version
make check
```

`make build` is static: `CGO_ENABLED=0`, `-trimpath`, and `-ldflags "-s -w"`. `make check` is gofmt, golangci-lint, and `go test -race`.

## Quick start

This report is a real run against the fault server's `dns-nxdomain` name. The resolver address and the CA file come from that server's manifest, and they change every start. `make e2e` and `make demo` use the same server.

```text
NETDIAG - Diagnostic Report
Target: nxdomain.test
[FAIL] DNS Resolution    NXDOMAIN: name does not exist
[SKIP] TCP Connectivity  skipped: dns failed
[SKIP] TLS Handshake     skipped: tcp skipped
[SKIP] HTTP Response     skipped: tcp skipped
From this host, the name does not exist (NXDOMAIN).
Next: Check the spelling and which resolver answered. This tool queries the host as written and does not apply a search domain.
```

The same check of `https://ok.test:<port>/` with that server's CA came back all PASS, exit 0, with the diagnosis "From this host, no fault was detected over any address that was checked."

## How to read a report

Read the paragraph under the rows. A SKIP row did not run. The page for each code, the exit rules, and what a warning means is [docs/interpreting-failures.md](docs/interpreting-failures.md).

Color is on only when stdout is a terminal, `NO_COLOR` is unset or empty, and `--no-color` was not passed. Windows stays plain. `--json` writes one document to stdout and leaves stderr empty. Usage errors still go to stderr and exit 64. `--pretty` indents the document and is a usage error without `--json`. Ctrl-C prints the rows that finished and exits 130 unless a phase already failed. In `--json` that document has `"interrupted": true`.

## When it only fails sometimes

A name often points at several servers. netdiag connects to every address and checks the certificate on each one. If one is down or has an old certificate, the report is a warning that names it:

```text
From this host, 1 of 3 addresses did not complete a TCP handshake: 192.0.2.3 (refused).
```

`-v` lists every address with its result and certificate fingerprint. `--ipv4` or `--ipv6` repeats the check over one family.

## Checking several URLs

Put one URL on each line of a file. Blank lines and lines that start with `#` are skipped. `--file -` reads stdin.

```bash
netdiag check --file urls.txt
```

```text
NETDIAG - URL List
[PASS] https://www.example.com/
[FAIL] https://api.example.com/health
       tls.expired: the certificate is expired. Check the clock on this machine.
[FAIL] https://files.example.com/
       tls.expired: the certificate is expired. Check the clock on this machine.
From this host, of 3 URLs, 2 failed and 0 warned.
Every failure has the same code (tls.expired). Look for something those hosts share.
```

Four URLs are checked at a time and the output stays in file order. `-v` prints the full report for each. `--json` prints one document per line, so `jq` reads it as is:

```bash
netdiag check --json --file urls.txt | jq -r 'select(.exit_code == 2) | "\(.target.url) \(.diagnosis.code)"'
```

A file holds at most 1000 URLs, and a bad line stops the run before anything is checked. `-H` is accepted only when every URL has the same scheme, host, and port, so a credential is not sent to every host in the list.

## Using it on a support ticket

1. Run `netdiag check <url>` on your machine, then ask the customer to run the same command on theirs. Each report only describes the host that ran it.
2. Compare the diagnosis paragraphs. A failure only on the customer's side points at their DNS, route, proxy, or trust store. The same failure on both points at the service.
3. Attach the output of `netdiag check --json --pretty <url>` to the ticket. Its `diagnosis.code` is a stable value to search or group tickets by.
4. Look the code up in [docs/interpreting-failures.md](docs/interpreting-failures.md) for what to check next.

Cookies, credentials, token shapes, and most query values are redacted. Hostnames, IP addresses, and URL paths are not, so read a report before posting it publicly.

## Flags

```text
--file path                 check one URL per line; - reads stdin
--timeout duration          per-phase timeout (default 5s)
--overall-timeout duration  overall timeout for each URL (default 30s)
--dns-server ip[:port]      DNS resolver IP (default /etc/resolv.conf)
--ipv4                      use only IPv4 for TCP, TLS, and HTTP
--ipv6                      use only IPv6 for TCP, TLS, and HTTP
--json                      print the JSON report on stdout, one line per URL
--pretty                    indent the JSON report (requires --json)
--insecure                  report certificate errors as warnings
--cacert file               PEM CA file that replaces the system trust store
--method GET|HEAD           HTTP method (default GET)
-H, --header Name: value    request header (repeatable)
--max-redirects n           redirects to follow (default 10)
--no-follow                 stop at the first response
-v, --verbose               show certificate chain, hops, and headers
--no-color                  disable color even on a terminal
--show-query                print query values (token shapes are still redacted)
```

`--timeout` is the budget for each phase. The HTTP budget covers the whole redirect chain. `--overall-timeout` is the hard bound for one URL. `--dns-server` is one resolver IP, port 53 if omitted. `--cacert` replaces the system trust store. `--insecure` still verifies the certificate; a failure becomes a warning and is named in the report, including on a later redirect hop. `--show-query` prints a banner. Query values are removed unless the key is `page`, `limit`, `offset`, `sort`, `format`, `lang`, or `locale`.

## Exit codes

- 0: every phase that ran passed.
- 1: at least one warning, and no failure. HTTP 4xx and 5xx are warnings, because the server answered.
- 2: at least one phase failed.
- 64: usage error. `--pretty` without `--json` is a usage error. `--json` itself is not.
- 130: the run was cancelled and no phase failed for another reason. The JSON status is `INCOMPLETE`. A phase that already failed stays exit 2.

SKIP does not change the code. With `--file` the exit code is the worst of all URLs: 2, then 130, then 1, then 0.

## JSON

`--json` prints schema version 1. Durations are integer microseconds (`duration_us` and the other `*_us` fields). `skew_us` is signed. All four phases are present, including SKIP. `details` is a typed object. The field list is [docs/schema/report.v1.json](docs/schema/report.v1.json).

This is `jq` against the NXDOMAIN run above:

```bash
netdiag check --json --dns-server 127.0.0.1:5353 --cacert ca.pem \
  https://nxdomain.test/health > report.json
status=$?
jq -r '.diagnosis.code, .diagnosis.primary' report.json
jq -r '.phases[] | select(.status == "FAIL" or .status == "WARN" or .status == "SKIP") | "\(.name) \(.status) \(.code)"' report.json
exit "$status"
```

```text
dns.nxdomain
From this host, the name does not exist (NXDOMAIN).
dns FAIL dns.nxdomain
tcp SKIP tcp.skipped
tls SKIP tls.skipped
http SKIP http.skipped
```

A pipeline swallows the exit code unless `pipefail` is set. Controls and bidi marks are removed before the document is written.

## Demo

[demo/README.md](demo/README.md) describes `make demo`. It needs Docker and `jq`. `make check` does not use Docker. The fault server is hostile on purpose. The compose file does not publish it on the host.

## What netdiag does not check

It does not check revocation. It does not read the hosts file, and it does not apply `resolv.conf` search domains or `ndots`. TCP and TLS check up to 8 addresses of each family. HTTP is sent to one of them, so a fault in a single backend's application can be missed. The result is what this host saw on this run.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability as [SECURITY.md](SECURITY.md) describes, not in a public issue.

## License

MIT. See [LICENSE](LICENSE).
