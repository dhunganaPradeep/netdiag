# Changelog

## [Unreleased]

- `netdiag check` walks DNS, TCP, TLS, and HTTP, then prints a diagnosis for this host.
- `--json` prints one schema-version-1 document. Durations are integer microseconds.
- Query values are redacted unless the key is on a short allowlist. `--show-query` is the opt-in, and token-shaped values are still removed.
- The fault server and `make demo` reproduce the same failures locally. The fault server is not linked into the netdiag binary.
- A host with no IPv6 route no longer warns on a dual-stack name. IPv6 addresses are listed and not dialed (`obs.no_local_ipv6`). A target with only IPv6 addresses fails as `tcp.no_local_ipv6`. JSON adds `host.ipv6_route`.
- A server that resets the connection before the TLS ClientHello is written is reported as `tls.closed`. It could be reported as `tls.other` when the operating system returned a broken pipe or an abort.
