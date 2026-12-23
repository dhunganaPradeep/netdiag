# Contributing

## Setup

You need Go 1.27 or newer. `make demo` also needs Docker Compose and `jq`.

```bash
make build   # static binary at ./netdiag
make check   # gofmt, golangci-lint, and go test -race
make e2e     # the fault matrix on its own
make demo    # the same faults, in containers
```

`make check` must pass before you open a pull request. CI also runs the tests on macOS and Windows.

## What belongs here

A feature belongs only if the diagnosis can state a new fact in one sentence. If the final paragraph cannot say something it could not say before, leave the feature out.

## Changing a diagnosis

- A new code needs a section in `docs/interpreting-failures.md` and a line in `docs/schema/codes.v1.txt`. Tests check both.
- The JSON document is schema version 1. Add fields; do not rename, remove, or change the meaning of one.
- Prefer a fault-server scenario in `internal/testserver` over a mock, so the end-to-end matrix covers the new case.
- Never print a value that has not passed through `internal/redact`.
- Add user-visible changes to `CHANGELOG.md`.

How the packages fit together is in [docs/architecture.md](docs/architecture.md).
