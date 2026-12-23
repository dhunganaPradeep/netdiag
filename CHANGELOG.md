# Changelog

## [Unreleased]

## [0.2.0] - 2026-12-23

First stable release. Version 0.1.0 was only published as a release candidate.

- `netdiag check` walks DNS, TCP, TLS, and HTTP, then prints a diagnosis for this host.
- `--json` prints one schema-version-1 document. Durations are integer microseconds.
- Query values are redacted unless the key is on a short allowlist. `--show-query` is the opt-in, and token-shaped values are still removed.
- The fault server and `make demo` reproduce the same failures locally. The fault server is not linked into the netdiag binary.
- A host with no IPv6 route no longer warns on a dual-stack name. IPv6 addresses are listed and not dialed (`obs.no_local_ipv6`). A target with only IPv6 addresses fails as `tcp.no_local_ipv6`. JSON adds `host.ipv6_route`.
- A server that resets the connection before the TLS ClientHello is written is reported as `tls.closed`. It could be reported as `tls.other` when the operating system returned a broken pipe or an abort.
- TCP and TLS check every address DNS returned, up to 8 per family. One bad address among good ones is a warning that names it (`tcp.partial`, `tls.partial`), and HTTP runs over a good one. Before, only the first address of each family was dialed.
- A connect that ends in a reset is reported as refused. It was `tcp.other`.
- `obs.cert_differs` notes that addresses presented different certificates.
- `--ipv4` and `--ipv6` limit TCP, TLS, HTTP, and redirects to one family.
- JSON adds `options.family`, `winner_address` and `addresses_omitted` for TCP, and `address` and `addresses` for TLS.
- The TCP duration is the winning dial. It no longer includes the wait for the other addresses.
