# CGO_ENABLED=0 applies to build and run only. The race detector needs cgo.
# golangci-lint is built with this machine's Go into .tools, at the CI version.
# A preinstalled binary from an older toolchain cannot typecheck the stdlib.
GO ?= go
BINARY := netdiag
PKG := ./cmd/netdiag
# git describe so tool.version is not "dev" in a real build. VERSION= overrides.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
MODULE := $(shell $(GO) list -m)
LDFLAGS := -s -w -X $(MODULE)/internal/app.Version=$(VERSION)
GOFLAGS := -trimpath
TOOLS := $(CURDIR)/.tools
GOLANGCI_LINT_VERSION := v2.16.0
GOLANGCI := $(TOOLS)/golangci-lint

.PHONY: build test race lint bench cover check run demo demo-ipv6 demo-down fmt-check e2e

build:
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BINARY) $(PKG)

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

$(GOLANGCI):
	GOBIN=$(TOOLS) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

lint: $(GOLANGCI)
	$(GOLANGCI) run ./...

fmt-check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }

bench:
	$(GO) test -bench=. -benchmem -run='^$$' ./...

cover:
	$(GO) test -race -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

check: fmt-check lint race

e2e:
	$(GO) test -race -count=1 ./e2e

run:
	CGO_ENABLED=0 $(GO) run $(GOFLAGS) -ldflags "$(LDFLAGS)" $(PKG) $(ARGS)

# demo needs Docker and jq. check does not.
demo:
	demo/run.sh

demo-ipv6:
	demo/run.sh ipv6

demo-down:
	demo/run.sh down
