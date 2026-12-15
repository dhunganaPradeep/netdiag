# Changelog

## [Unreleased]

- `netdiag check` walks DNS, TCP, TLS, and HTTP, then prints a diagnosis for this host.
- `--json` prints one schema-version-1 document. Durations are integer microseconds.
- Query values are redacted unless the key is on a short allowlist. `--show-query` is the opt-in, and token-shaped values are still removed.
- The fault server and `make demo` reproduce the same failures locally. The fault server is not linked into the netdiag binary.
