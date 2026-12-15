#!/bin/sh
# Narrative demo against the compose fault server.
# Expected diagnosis codes and exit codes come from the fault manifest,
# which is the scenario registry printed after listen.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

mode=${1:-}
if [ -n "$mode" ] && [ "$mode" != "ipv6" ] && [ "$mode" != "down" ]; then
  echo "usage: demo/run.sh [ipv6|down]" >&2
  exit 2
fi

if [ "$mode" = "down" ]; then
  docker compose -f compose.yaml -f compose.ipv6.yaml --profile ipv6 down -v --remove-orphans
  exit 0
fi

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "docker compose is required" >&2
  exit 1
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi

COMPOSE_EXTRA=
if [ "$mode" = "ipv6" ]; then
  COMPOSE_EXTRA="-f compose.ipv6.yaml --profile ipv6"
fi

compose() {
  # COMPOSE_EXTRA is a fixed list of flags with no spaces inside a flag.
  # shellcheck disable=SC2086
  docker compose -f compose.yaml $COMPOSE_EXTRA "$@"
}

VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
export VERSION
export COMPOSE_ANSI=never

compose build
compose up -d --wait --wait-timeout 60 faults

manifest=$(compose exec -T faults cat /data/manifest)
dns=$(printf '%s\n' "$manifest" | awk -F '\t' '$1 == "dns" { print $2; exit }')
ca=$(printf '%s\n' "$manifest" | awk -F '\t' '$1 == "ca" { print $2; exit }')
if [ -z "$dns" ] || [ -z "$ca" ]; then
  echo "manifest is missing dns or ca" >&2
  printf '%s\n' "$manifest" >&2
  exit 1
fi

pass=0
fail=0
skipped=0
codefile=
trap 'if [ -n "${codefile:-}" ]; then rm -f "$codefile"; fi' EXIT

run_scenario() {
  name=$1
  title=$2
  line=$(printf '%s\n' "$manifest" | awk -F '\t' -v n="$name" '$1 == n { print; exit }')
  if [ -z "$line" ]; then
    echo "FAIL $name: not in the manifest"
    fail=$((fail + 1))
    return
  fi
  url=$(printf '%s\n' "$line" | awk -F '\t' '{ print $2 }')
  want_code=$(printf '%s\n' "$line" | awk -F '\t' '{ print $3 }')
  want_exit=$(printf '%s\n' "$line" | awk -F '\t' '{ print $4 }')
  timeout=$(printf '%s\n' "$line" | awk -F '\t' '{ print $5 }')
  skip=$(printf '%s\n' "$line" | awk -F '\t' '{ print $6 }')
  if [ -z "$timeout" ]; then
    timeout=2s
  fi
  echo
  echo "== $title ($name) =="
  if [ -n "$skip" ]; then
    echo "SKIP $name: $skip"
    skipped=$((skipped + 1))
    return
  fi
  set +e
  compose run --rm --no-deps -T netdiag \
    check --no-color --dns-server "$dns" --cacert "$ca" \
    --timeout "$timeout" --overall-timeout 20s "$url"
  code=$?
  json=$(compose run --rm --no-deps -T netdiag \
    check --no-color --json --dns-server "$dns" --cacert "$ca" \
    --timeout "$timeout" --overall-timeout 20s "$url")
  jcode=$?
  set -e
  got=$(printf '%s\n' "$json" | jq -r '.diagnosis.code') || got=
  if [ "$code" -eq "$want_exit" ] && [ "$jcode" -eq "$want_exit" ] && [ "$got" = "$want_code" ]; then
    echo "PASS $name diagnosis $got exit $code"
    pass=$((pass + 1))
  else
    echo "FAIL $name human_exit $code json_exit $jcode diagnosis ${got:-<empty>} want $want_code exit $want_exit"
    fail=$((fail + 1))
  fi
}

run_scenario http-200 "healthy"
run_scenario dns-nxdomain "DNS NXDOMAIN"
run_scenario tcp-refused "refused port"
run_scenario tcp-drop "blackhole timeout"
run_scenario tls-expired "expired cert"
run_scenario tls-incomplete-chain "incomplete chain"
run_scenario http-503 "HTTP 503"
run_scenario http-loop "redirect loop"
run_scenario tcp-v6-blackhole "broken IPv6"

echo
echo "== json (http-503) =="
line=$(printf '%s\n' "$manifest" | awk -F '\t' '$1 == "http-503" { print; exit }')
url=$(printf '%s\n' "$line" | awk -F '\t' '{ print $2 }')
want_code=$(printf '%s\n' "$line" | awk -F '\t' '{ print $3 }')
want_exit=$(printf '%s\n' "$line" | awk -F '\t' '{ print $4 }')
timeout=$(printf '%s\n' "$line" | awk -F '\t' '{ print $5 }')
skip=$(printf '%s\n' "$line" | awk -F '\t' '{ print $6 }')
if [ -n "$skip" ]; then
  echo "FAIL http-503 json: $skip"
  fail=$((fail + 1))
else
  codefile=$(mktemp)
  got=$(
    {
      set +e
      compose run --rm --no-deps -T netdiag \
        check --no-color --json --dns-server "$dns" --cacert "$ca" \
        --timeout "$timeout" --overall-timeout 20s "$url"
      echo $? >"$codefile"
    } | jq -r '.diagnosis.code'
  ) || true
  jcode=$(cat "$codefile")
  echo "$got"
  if [ "$jcode" -eq "$want_exit" ] && [ "$got" = "$want_code" ]; then
    echo "PASS http-503 json diagnosis $got exit $jcode"
    pass=$((pass + 1))
  else
    echo "FAIL http-503 json exit $jcode diagnosis ${got:-<empty>} want $want_code exit $want_exit"
    fail=$((fail + 1))
  fi
fi

echo
echo "demo: pass=$pass fail=$fail skip=$skipped"
netdiag_size=$(docker image inspect netdiag:demo --format '{{.Size}}')
faults_size=$(docker image inspect netdiag-faults:demo --format '{{.Size}}')
echo "image netdiag:demo ${netdiag_size} bytes"
echo "image netdiag-faults:demo ${faults_size} bytes"
if [ "$fail" -ne 0 ]; then
  exit 1
fi
