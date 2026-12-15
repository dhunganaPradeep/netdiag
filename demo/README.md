# Demo

`make demo` builds two images and runs them against the fault server. The sequence is a healthy check, NXDOMAIN, a refused port, an iptables blackhole, an expired certificate, an incomplete chain, HTTP 503, a redirect loop, and one `--json` run of the 503 piped through `jq`. With the IPv6 profile, it also runs the broken-IPv6 case: AAAA is dropped and A connects.

The script reads each scenario's diagnosis code, exit code, and skip reason from the fault server's manifest. That manifest is the scenario registry. A mismatch fails the script. A skip is printed and is not a mismatch: it means the packet-drop rule could not be installed, or the IPv6 profile is not up.

`make check` does not use Docker.

## What you need

Docker Compose and `jq`. The fault image has `iptables`. The netdiag image is distroless static and includes a CA bundle, so a check of a public site from that image is not `tls.no_trust_store`.

```bash
make demo
make demo-down
```

`make demo-down` removes the project and the named volume that holds the CA. The CA and the keys are generated when the faults container starts. They are not in the repo or in an image layer.

## What each scenario shows

| Order | Scenario | What you should see | Diagnosis | Exit |
| --- | --- | --- | --- | --- |
| healthy | `http-200` | all four phases PASS | `ok` | 0 |
| DNS NXDOMAIN | `dns-nxdomain` | DNS FAIL, later phases SKIP | `dns.nxdomain` | 2 |
| refused port | `tcp-refused` | TCP FAIL | `tcp.refused` | 2 |
| blackhole timeout | `tcp-drop` | TCP FAIL after the phase budget; the SYN is dropped | `tcp.timeout` | 2 |
| expired cert | `tls-expired` | TLS FAIL | `tls.expired` | 2 |
| incomplete chain | `tls-incomplete-chain` | TLS FAIL | `tls.incomplete_chain` | 2 |
| HTTP 503 | `http-503` | HTTP WARN, and the diagnosis is the 503 | `http.status_503` | 1 |
| redirect loop | `http-loop` | HTTP FAIL | `http.redirect_loop` | 2 |
| broken IPv6 | `tcp-v6-blackhole` | TCP WARN, then TLS and HTTP still run on IPv4 | `tcp.v6_no_response` | 1 |

The broken-IPv6 row runs only with the `ipv6` profile. Without it the script prints a skip. The blackhole row skips, with a reason, when the faults container cannot install the `iptables` rule (no `NET_ADMIN`, or no kernel support).

## Run one check yourself

The manifest lists every URL. The port changes each start.

```bash
docker compose -f compose.yaml up -d --wait faults
docker compose -f compose.yaml exec faults cat /data/manifest
docker compose -f compose.yaml run --rm netdiag \
  check --dns-server 172.28.90.10:5353 --cacert /data/ca.pem \
  https://ok.test:<port>/
```

`--dns-server` is the faults container's address, not the netdiag container's loopback. `--cacert` is the CA on the shared volume. The same flags are what `make demo` passes.

## IPv6 profile

IPv6 is off unless you ask for it. The profile adds ULA `fdad:9::/64` and an `ip6tables` DROP on the broken-IPv6 scenario's port only, so v6 hangs while v4 works. This is aimed at Linux. Docker Desktop's IPv6 support is flaky; leave the profile off there.

```bash
make demo-ipv6
```

That is `docker compose -f compose.yaml -f compose.ipv6.yaml --profile ipv6`.

## Do not publish the fault server

`netdiag-faults` is intentionally hostile: open redirects, self-signed and expired certificates, and secrets in headers. The compose file uses `expose`, not `ports`. Nothing is published on the host's LAN. Do not add a `ports:` entry to reach it from another machine.

`NET_ADMIN` is added only on the faults container, and every other capability is dropped. The faults process runs as root because that is what lets `iptables` use `NET_ADMIN`. The netdiag container drops every capability, runs as uid 65532, and has a read-only root filesystem.

The network is `172.28.90.0/24`. The faults container is `172.28.90.10`. The netdiag container is `172.28.90.20`.
