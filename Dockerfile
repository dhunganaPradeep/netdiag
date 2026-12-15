# syntax=docker/dockerfile:1

FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN module="$(go list -m)" \
    && CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X ${module}/internal/app.Version=${VERSION}" \
        -o /out/netdiag ./cmd/netdiag

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=build /out/netdiag /netdiag
USER 65532:65532
ENTRYPOINT ["/netdiag"]
