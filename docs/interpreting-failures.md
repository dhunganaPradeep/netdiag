# Interpreting failures

A report is four phases. Read the diagnosis at the bottom, not the first non-PASS row. An IPv6 timeout is a warning when this host has an IPv6 route, and an HTTP 503 is also a warning; the 503 is the cause, and the IPv6 timeout is listed under "Also noteworthy". A missing IPv6 route is a fact about this machine. Later SKIP rows did not run; they are not extra failures.

The default report is compact: a title, the target host, one line per phase, then the primary sentence, next steps, and, when present, "Also noteworthy" and "Observations". `-v` adds the lines under a row: DNS addresses and queries, TCP attempts, the certificate chain, redirect hops, and recorded response headers. That is where a redirect target and a `Server` header show up.

netdiag runs on this machine. TCP and TLS check every address DNS returned, up to 8 per family, and HTTP runs over one of them. A pass here does not mean the customer's network, proxy, or TLS client is fine.

`--insecure` prints a banner that does not depend on color: `WARNING: --insecure is set; certificate verification failures are reported as warnings`. Color is used only on a terminal, and only when `NO_COLOR` is unset or empty and `--no-color` was not passed. Windows output is plain text.

Ctrl-C prints the rows that finished and marks the rest SKIP `interrupted`. Exit 130 unless a phase failed for a reason other than the cancellation. In `--json`, that cancelled run has `"status": "INCOMPLETE"` and `"interrupted": true`. A phase that already failed stays `FAIL` and exit 2. A cancelled lookup is not reported as a DNS timeout.

Remote text (`Server`, certificate subjects, `Location`, error text) is shown with terminal control characters removed and each field capped. A password, userinfo, or token-shaped string is `REDACTED` before anything is printed.

Status and exit rules are in the next two sections.

## How to read a row

- **PASS** — the phase succeeded and looks healthy.
- **WARN** — the phase finished, and a person should look. The network path may still be fine.
- **FAIL** — this phase did not succeed. Dependents are SKIP.
- **SKIP** — not executed. The summary names the dependency that failed.

The diagnosis is the primary sentence. Next steps say what to open. "Also noteworthy" lists every other warning. Observations (a slow phase, a proxy variable, Date skew, a missing IPv6 route) do not change the status or the exit code.

## Exit codes

- **0** — every executed phase passed.
- **1** — at least one warning, no failure.
- **2** — at least one failure.
- **64** — the command line was wrong, so no check ran. `--json` runs the check. `--pretty` without `--json` is a usage error.
- **130** — Ctrl-C, and no phase failed on its own. JSON `status` is `INCOMPLETE`.

SKIP does not change the exit code. With `--file` the process exits with the worst code of any URL: 2, then 130, then 1, then 0. `--insecure` prints a banner even when every phase passed. A certificate problem that `--insecure` causes the tool to accept is a warning, not a pass. That includes a later hop whose certificate failed and the original target's certificate was fine.

## Short-circuit

DNS failure skips TCP, TLS, and HTTP. A DNS warning does not: one family still returned addresses. TCP failure skips TLS and HTTP. A TCP warning does not: one family connected, and TLS uses that connection. TLS failure skips HTTP. TLS SKIP skips HTTP unless the URL is `http://`; that URL still needs TCP PASS or TCP WARN. TLS WARN, including a certificate problem that `--insecure` downgraded, still runs HTTP. Do not debug a SKIP row; debug the FAIL above it.

## DNS

DNS lists every A and AAAA record and its TTL. It does not choose an address. TCP does that. Both families are queried at once. The summary is one of the rows below. The details name the resolver that answered, the CNAME chain, and how long each query took.

An IP address in the URL is SKIP (`ip literal`). DNS was not asked. If a later phase fails, the address itself is what to debug.

netdiag does not read the hosts file and does not apply `resolv.conf` `search` or `ndots`. The URL host is queried as one absolute name. `ping api` may still use a search domain (`api.corp.example`), and `ping files` may still use `/etc/hosts` or an equivalent. A name that exists only in the hosts file, or only after a search suffix, is NXDOMAIN or a resolver error here.

| Outcome | What it means | What to check next |
| --- | --- | --- |
| PASS, A and AAAA | Both families returned addresses. | Nothing in DNS. If the connection still fails, read TCP. |
| PASS, one family only | The name is v4-only or v6-only. A missing AAAA (or a missing A) with a normal empty answer is not a failure. | Confirm the zone is supposed to publish only that family. |
| WARN, one family errored | The other family returned addresses, so a dial can still be tried. The summary names the broken side (timeout, network error, SERVFAIL, REFUSED, NXDOMAIN, or a CNAME loop). | AAAA timing out while A works is often a firewall dropping IPv6 DNS, or a resolver that mishandles AAAA. |
| FAIL, NXDOMAIN | The resolver says the name does not exist. | Spelling, the search domain you expected (this tool queries the host as written and does not apply `resolv.conf` search), and which resolver answered. Split horizon shows up here. |
| FAIL, NODATA | The name exists and has no A or AAAA. This is not a timeout and not NXDOMAIN. | The record type at the authoritative DNS. A CNAME to a name with no address is still NODATA. |
| FAIL, SERVFAIL or REFUSED | The resolver failed the query or refused it. SERVFAIL is often a broken zone or DNSSEC. REFUSED is policy. | The resolver logs. Retry that name with `--dns-server` pointed at a different recursive resolver. |
| FAIL, timed out | No answer before the deadline. The name may still exist. | Reachability of the resolver IP, firewalls, and `--timeout`. Do not treat this as NXDOMAIN. |
| FAIL, network error | The socket to the resolver failed (refused, unreachable, no route) or the message was unusable. | The resolver address, local routing, and that `--dns-server` is an IP, not a hostname. |
| FAIL, CNAME loop or chain longer than 8 | The zone's aliases do not end. | The CNAME chain in the details. This is a DNS data bug, not a connectivity timeout. |
| FAIL, classification degraded | Windows used the system resolver, which cannot tell NXDOMAIN from NODATA and does not report TTLs or the CNAME chain. | Run again with `--dns-server` set to an IP. That uses the stub resolver and the rows above. |

`--dns-server` is one IP. Brackets are required for an IPv6 address with a non-default port (`[2001:db8::53]:5353`). The default is the `nameserver` lines in `/etc/resolv.conf` (at most three). A UDP response marked truncated is retried once over TCP; the addresses in the report come from that TCP answer.

## TCP

The port comes from the URL: 443 for https, 80 for http, and an explicit port wins. TCP dials every address at the same time, up to 8 of each family. The summary counts any address over that limit. The winner is whichever handshake finishes first. If they finish together, IPv6 wins. For https, TLS checks every connection that opened, and HTTP uses one that passed. For http, HTTP uses the winner and the others are closed. A redirect to another origin dials its own connection. `--ipv4` and `--ipv6` limit all of this, including redirects, to one family.

| Outcome | What it means | What to check next |
| --- | --- | --- |
| PASS, one family | That family completed a handshake. The other family had no address to dial. | Nothing in TCP. If the request still fails, read TLS or HTTP. |
| PASS, both families | Both handshakes completed. The summary names the winner and both connect times. | Nothing in TCP. A browser may still have picked a different address from the DNS list. |
| PASS, IPv6 not tried | This host has no route to global IPv6, and IPv4 connected. The summary lists the IPv6 addresses. They were not dialed. `obs.no_local_ipv6` does not change the exit code. | This machine's IPv6 route, when the service has to be reached over IPv6. The server was not at fault. |
| WARN, one family failed | One handshake completed and the other did not. This is the broken-IPv6 case when this host has an IPv6 route, IPv6 times out, and IPv4 connects. TLS still runs, on the winner. | The failing family's address, route, and firewall. The working family shows the service itself is up. |
| WARN, reachable on N of M addresses | Some addresses connected and others did not. Clients that are sent to a bad one fail, so this looks intermittent. The diagnosis names the addresses (`tcp.partial`). | The machine behind each address named, and whether it should still be in DNS. |
| FAIL, no local IPv6 route | The target has no IPv4 address, and this host has no route to global IPv6. The server was not dialed. | IPv6 on this machine. |
| FAIL, connection refused | A peer sent a reset. Something is reachable and is refusing the port. | The process listening on that port, and any firewall that rejects rather than drops. |
| FAIL, timed out | No handshake before the deadline. The host may be up, slow, or dropping SYNs. | The address, the route, and firewalls that drop packets. Do not read this as a closed port. |
| FAIL, network unreachable | The local stack or a router has no route to that network. | Local routes and the upstream that should carry that prefix. |
| FAIL, host unreachable | There is no route to that host. | The address and the last router that should have forwarded it. |
| FAIL, both families | Neither handshake completed. The summary names each side. | The errors above. Start with the one that is a refusal or an unreachable; a timeout is the least specific. |
| WARN, no response within Xms | The other family had not answered when the grace window ended. The full `--timeout` was not used. | It does not prove that family is down. A longer wait might still connect. The winner is already known. |
| SKIP | DNS failed, or DNS was skipped for a reason other than an IP literal. | The DNS row. An IP literal is dialed even though DNS is SKIP. |

A timeout does not prove the name is wrong (that is DNS), that the port is closed (that is a refusal), or that the host is powered off. It proves only that no handshake finished in time. Unreachable is different: some router, or this machine, actively reported that it could not forward the packet. Refusal is different again: a machine answered with a reset.

Once one address connects, the others share a short grace window: three times the winner's connect time, at least 1.5s and at most 3s, and never longer than the time still left on the phase deadline. If the deadline is what stops the wait, the row says timed out. If the grace window stops it, the row says the full timeout was not used.

### No local IPv6 route

The check asks once per run, in parallel with DNS, whether this host has a route to global IPv6. The probe is a UDP connect to a documentation address and sends no packets. Loopback, link-local, and unique-local addresses are still dialed, because that route is not what reaches them.

Three cases:

- **No route, and IPv4 connects.** TCP is PASS. The summary lists the IPv6 addresses and says they were not tried because this host has no IPv6 route. The diagnosis adds `obs.no_local_ipv6`. The observation does not change a status or the exit code. TLS and HTTP still run on the IPv4 connection.
- **No route, and the target has only IPv6 addresses.** TCP is FAIL, code `tcp.no_local_ipv6`. The sentence says the limitation is this host, not the server. TLS and HTTP are skipped.
- **A route exists, and the IPv6 dial fails, times out, or gets no response.** Unchanged. IPv4 connecting makes TCP a warning (`tcp.v6_timeout`, `tcp.v6_no_response`, and the other `tcp.v6_*` codes).

## TLS

TLS uses the sockets TCP opened. It does not resolve or dial. With more than one address, every connection is handshaken at the same time and the row describes the best one. Once one succeeds, the others get at least 2s, or three times its handshake. Both waits are long enough for one lost packet to be sent again. The handshake completes even when the certificate is bad, and the chain is verified afterwards. A PASS means the chain is valid for this name and expires more than 30 days from now. It does not mean the certificate is unrevoked: OCSP and CRLs are not checked.

An `http://` URL is SKIP. TLS was not attempted. TCP FAIL or TCP SKIP is SKIP. TCP WARN still handshakes, on the winner.

| Outcome | What it means | What to check next |
| --- | --- | --- |
| PASS, expires in Nd | The chain is trusted for this name and expiry is outside 30 days. | Nothing in TLS. If the request still fails, read HTTP. |
| WARN, expires in Nd | The chain is valid and expires within 30 days, including on the 30th day. | Renew the certificate. The connection can still succeed. |
| WARN, server negotiated TLS 1.0 or 1.1 | The handshake completed on a legacy protocol. The summary names the version. A certificate that also expires within 30 days is mentioned in the same line. | Why the server does not offer TLS 1.2 or 1.3. A disabled cipher (RC4, 3DES, static RSA) is a different row: no shared cipher. |
| WARN, N of M addresses did worse | At least one address passed, and another failed or warned. The summary and the diagnosis name it (`tls.partial`). HTTP ran over a good address. | The certificate and TLS configuration on each address named. A renewal or a deploy that missed one server looks like this. |
| FAIL, certificate expired | The leaf's notAfter is in the past. The summary says to check the local clock. | The clock on this machine, then the certificate's dates in the details. A wrong client clock is a common cause. |
| FAIL, certificate not yet valid | The leaf's notBefore is in the future. The summary says to check the local clock. | The clock on this machine. A certificate issued "tomorrow" against a clock that is behind looks the same. |
| FAIL, hostname mismatch | The leaf's SANs do not include this host. The summary lists the names that were presented. | The name in the URL, and whether the certificate was issued for a different host. An IP target is checked against IP SANs, and no SNI is sent. |
| FAIL, self-signed certificate | The leaf signed itself, and that certificate is not in the trust store. | Whether this server is supposed to use a private certificate. Trust it with `--cacert` only when that is intentional. |
| FAIL, untrusted root | An issuer was sent, and it does not chain to a root this process trusts. | The issuer in the details. A corporate TLS-intercepting proxy re-signs the connection with its own CA; the proxy's root has to be in the trust store or passed with `--cacert`. A private API's CA is the same shape. |
| FAIL, incomplete chain | The leaf's issuer was not in the handshake, and it is not a trusted root. The summary says the server likely omits the intermediate. If the leaf has an AIA extension, the summary says so. | The server's certificate chain. Browsers often fetch the missing intermediate from AIA. This tool does not, so a site that works in a browser can fail here until the server sends the intermediate. |
| FAIL, no trust store available | There is no CA bundle to verify against. This is not an untrusted certificate. | A container image built FROM scratch, or a host with an empty CA bundle. Install the system roots, or pass `--cacert`. The demo image is distroless static, which includes a CA bundle, so a check of a public site from that image is not this row. `--cacert` is how the demo trusts the fault CA. |
| FAIL, plain HTTP on a TLS port | The first bytes were not a TLS record. | The port. A cleartext HTTP server on 443 looks like this. |
| FAIL, protocol version not supported | The peers could not agree on a TLS version, or the peer sent that alert. | The server's minimum version. TLS 1.0 and 1.1 can still complete and are a warning, not this row. |
| FAIL, no shared cipher suite | The peer's cipher list does not overlap the client's, or it sent a handshake-failure alert. | The server's cipher configuration. Suites this client leaves disabled (RC4, 3DES, static RSA) stay disabled on purpose. |
| FAIL, server alert | The peer aborted the handshake with a TLS alert. The summary includes the alert text. | The alert. `internal error` and `unrecognized name` are server-side. |
| FAIL, peer closed the connection during the handshake | The connection was reset or closed before the handshake finished. | A middlebox, a server that crashed mid-handshake, or a firewall that drops the session after the ClientHello. |
| FAIL, handshake timed out | No handshake before the deadline. Cancellation is the same row. | The path and `--timeout`. A timeout is not a certificate error. |
| SKIP | The URL is `http://`, or TCP failed or was skipped. | The row named in the summary. An `http://` URL keeps the TCP socket for HTTP. |

`--cacert` replaces the system trust store. It does not add to it. The file is PEM and may contain several CA certificates. A missing file or a file with no certificate is a usage error (exit 64), and the file body is not printed.

`--insecure` does not skip verification. Every verification failure above becomes a warning whose summary starts with `would fail without --insecure:`. Handshake failures stay failures. The warning is how a support report shows that trust was not established. The banner is plain text and does not depend on color.

## HTTP

DNS, TCP, and TLS describe the original target. The first HTTP hop reuses that connection. A later hop to the same origin reuses it while the server keeps it open. A hop to another origin (a different scheme, host, or port) resolves and dials on its own, with the same `--dns-server`, `--cacert`, and `--insecure` policy. Those timings sit on the hop list, which `-v` prints. They are not extra phases. The phase budget covers the whole chain. Verification on a fresh hop always runs. `--insecure` downgrades a bad certificate to a note on that hop, and the HTTP row becomes a warning when that note is present, even if the final status is 200. The TLS row does not cover the redirect target.

The final response decides the row. An intermediate 301 or 302 does not. The body is not stored.

| Outcome | What it means | What to check next |
| --- | --- | --- |
| PASS, 2xx | The server answered successfully, and no later hop needed `--insecure` to pass verification. The summary is the status line. | Nothing in HTTP. A clock problem can still be in the details: `Date` skew over 5 minutes is recorded and does not change this row. Compare it with a TLS "not yet valid" or "expired" row. |
| WARN, 3xx and `--no-follow` | Redirects were not followed. The summary is the status line. `Location` is in the details, not the summary. | The `Location` value, then run again without `--no-follow` if the next hop is what you need. |
| WARN, 401 or 403 | The server refused the caller. The summary is the status text. | The `Authorization` header you passed with `-H`, and the application's auth rules. This tool does not keep cookies. |
| WARN, 404 | The path was not found. The network path worked. | The path in the URL. |
| WARN, 429 | The server asked the client to slow down. `Retry-After` is in the summary when the server sent it. | The client's request rate and the server's limit. |
| WARN, 500 | The application failed. `Server` and `Via` are in the summary when present. | Application logs, not the route to this host. |
| WARN, 502, 503, or 504 | A gateway or the upstream failed. `Retry-After`, `Server`, and `Via` are in the summary when present. | The proxy or upstream those headers name. |
| WARN, other 4xx or 5xx | The server answered and the status is not one of the rows above. A 5xx still includes `Retry-After`, `Server`, and `Via` when present. | The status and the application. |
| WARN, redirected from https to http | Some hop left TLS for cleartext. The final status is still reported, and the row is a warning even when that status is 2xx. | Why the server sends clients to `http://`. Treat anything after that hop as exposed. |
| WARN, would fail without --insecure | A hop's certificate failed verification and `--insecure` kept the request going. The summary names the certificate problem. A 200 is still a warning. The TLS row only describes the original host, so a healthy first hop does not cover this. | The certificate on the hop named in the summary (`-v` prints the hop list). This run did not establish trust for that host. |
| FAIL, request timed out | No response headers before the phase deadline. | The path, the server, and `--timeout`. A slow first byte is this row. Ctrl-C is not this row: that phase becomes SKIP `interrupted` and the exit code is 130 unless something else failed. |
| FAIL, connection refused | A fresh hop's TCP dial was refused. The original target's refusal is a TCP row, and HTTP is then SKIP. | The port on the host named in the hop list. |
| FAIL, TLS on a later hop | A redirect target failed the handshake or failed verification without `--insecure`. There is no separate TLS row for that host. The summary names the certificate or handshake problem. | That host's certificate, name, and trust store. `--insecure` continues, records `would fail without --insecure` on the hop, and makes the HTTP row a warning. |
| FAIL, redirect loop | The same normalized URL appeared twice. The key includes the userinfo, path, and query. | The hop list. There is no cookie jar, so a login that needs `Set-Cookie` looks like a loop or a 401. |
| FAIL, too many redirects | The chain exceeded `--max-redirects` (default 10). `--max-redirects 0` follows nothing, so the first 3xx is this failure. That is different from `--no-follow`, which is a warning. | The hop list, and whether the limit is what you meant. |
| SKIP | TLS failed, TLS was skipped for a reason other than an `http://` URL, or TCP failed or was skipped. | The row named in the summary. |

`--method` is `GET` or `HEAD`. `-H` / `--header` is repeatable (`Name: value`). A bad method, a bad header, or a negative `--max-redirects` is a usage error (exit 64) and the value is not printed. On the first hop to another origin, and on every hop after that, `Authorization`, `Cookie`, and `Proxy-Authorization` are removed. Other request headers are still sent. A same-origin hop keeps the three.

`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` are not used. The client connects directly, and the details say so when any of those variables is set. The customer's process may still be using a proxy. A report that passes here and fails in the customer client is often that mismatch. The note names the variables, not their values.

Recorded response headers are a fixed list: `Content-Type`, `Content-Length`, `Server`, `Via`, `Retry-After`, `Location`, `Cache-Control`, `Strict-Transport-Security`, `Date`, and request-id headers (`Request-Id`, `X-Request-Id`, `X-Correlation-Id`, `X-Trace-Id`, `X-Amzn-RequestId`, `X-Amzn-Trace-Id`, `CF-Ray`, `Traceparent`). `Set-Cookie` and `Authorization` are never recorded. The hop URL is kept in full, including the query, until the output boundary redacts it. The summary does not contain the URL. The printed report replaces userinfo and the fragment with `REDACTED`, replaces every query value except `page`, `limit`, `offset`, `sort`, `format`, `lang`, and `locale`, and strips token-shaped strings. `--show-query` prints the values and a banner; token shapes are still removed. A secret that lives only in the path and is not a known token shape can still be printed.

## Diagnosis

Priority, not the first non-PASS row:

- **Primary** is the earliest FAIL. Later phases are SKIP because of it, and SKIP is never a cause. With no FAIL, the primary is the HTTP warning. With neither, it is the earliest remaining warning.
- **Secondary** is every other warning, in phase order, under "Also noteworthy". An `--insecure` downgrade on the first hop (`tls.insecure`) or a later hop (`http.insecure`) is always at least secondary, and primary when nothing outranks it.
- **Observations** never change a status or the exit code. DNS is slow when the lookup takes more than 500ms. TCP connect time is the round-trip estimate, not a slow finding. The TLS handshake is slow when it takes more than three times that connect, and at least 50ms. Server processing is the time to first byte minus that connect. It is slow when that remainder is more than twice the connect, and at least 500ms. A sub-millisecond path does not flag. If TCP did not pass or warn, those two notes are omitted. A proxy variable, a Date skew over five minutes, and a missing IPv6 route when IPv4 connected are observations too.

Every sentence is scoped to this host and, where a dial is the subject, to the addresses that were dialed. The wording is a function of typed outcome codes, not of summary text.

### ok

From this host, no fault was detected over any address that was checked. Run netdiag from the customer's network, and check that client's proxy, DNS, and TLS configuration. HTTP ran over one address, so a fault in one backend's application can still be intermittent.

### run.interrupted

The run was cancelled before a fault was found. Run it again. A FAIL that is not the cancellation stays the primary cause, and the exit code stays 2.

### dns.nxdomain

From this host, the name does not exist. Check the spelling and which resolver answered. This tool queries the host as written and does not apply a search domain.

### dns.nodata

The name exists and has no A or AAAA records. Check the record type. This is not a timeout and not NXDOMAIN.

### dns.servfail

The resolver returned SERVFAIL. Check its logs, or retry with `--dns-server` pointed at another resolver.

### dns.refused

The resolver refused the query. Check its policy, or point `--dns-server` at another resolver.

### dns.timeout

No DNS answer before the deadline. The name may still exist. Do not treat this as NXDOMAIN.

### dns.network

The path to the resolver failed. `--dns-server` takes an IP, not a hostname.

### dns.cname_loop

The CNAME chain repeats. This is a DNS data bug, not a connectivity timeout.

### dns.cname_limit

The CNAME chain is longer than 8. This is a DNS data bug, not a connectivity timeout.

### dns.degraded

The system resolver could not tell NXDOMAIN from NODATA and did not report TTLs or the CNAME chain. Run again with `--dns-server` set to an IP.

### dns.mixed

The A and AAAA lookups failed in different ways. Read the query lines.

### dns.partial

One family returned records and the other failed. AAAA timing out while A works is often a firewall dropping IPv6 DNS. TCP still dials the family that worked.

### dns.invalid

The target host is not a name that can be queried.

### dns.unclassified

The DNS phase failed or warned without an outcome code. Read the DNS row. The sentence does not quote that row.

### tcp.timeout

The connection timed out over every address that was dialed. A timeout is not a closed port.

### tcp.refused

The connection was refused over every address that was dialed. Something is reachable and is rejecting the port.

### tcp.network_unreachable

There is no route to that network over every address that was dialed.

### tcp.host_unreachable

There is no route to that host over every address that was dialed.

### tcp.no_response

The grace window ended before the dial finished. That does not prove the family is down.

### tcp.other

The dial failed and did not match a more specific TCP code.

### tcp.both

No address completed a handshake, and they did not all fail the same way. Start with a refusal or an unreachable result.

### tcp.no_address

There was no address to dial. With `--ipv4` or `--ipv6`, the name has no address of that family.

### tcp.partial

Some addresses completed a TCP handshake and others did not. The sentence names up to three of the bad ones and why each failed. Later phases ran over an address that connected. This is a common cause of "it fails sometimes": check the machine behind each address named, and take it out of DNS or the load balancer until it answers.

### tcp.no_local_ipv6

This host has no IPv6 route, and the target has no IPv4 address, so IPv6 was not tried. The limitation is this machine, not the server. The server was not contacted.

### tcp.failed

TCP did not start the dial. Read the TCP row.

### tcp.unclassified

The TCP phase failed or warned without an outcome code. Read the TCP row.

### tcp.v6_timeout

IPv6 timed out and IPv4 connected. This host had an IPv6 route. Check that route and the firewall. The service answered on IPv4 from this host.

### tcp.v4_timeout

IPv4 timed out and IPv6 connected.

### tcp.v6_refused

IPv6 refused the connection and IPv4 connected.

### tcp.v4_refused

IPv4 refused the connection and IPv6 connected.

### tcp.v6_network_unreachable

IPv6 had no route to the network and IPv4 connected.

### tcp.v4_network_unreachable

IPv4 had no route to the network and IPv6 connected.

### tcp.v6_host_unreachable

IPv6 had no route to the host and IPv4 connected.

### tcp.v4_host_unreachable

IPv4 had no route to the host and IPv6 connected.

### tcp.v6_no_response

IPv6 did not answer within the grace window and IPv4 connected. The full timeout was not used.

### tcp.v4_no_response

IPv4 did not answer within the grace window and IPv6 connected. The full timeout was not used.

### tcp.v6_other

IPv6 failed to connect and IPv4 connected.

### tcp.v4_other

IPv4 failed to connect and IPv6 connected.

### tls.expired

The certificate is expired. If a Date skew was recorded, the sentence says the local clock is ahead of or behind the server by that amount. With no Date, check the clock on this machine. If Date matches this clock, the certificate dates are the problem.

### tls.not_yet_valid

The certificate is not yet valid. The clock wording is the same as `tls.expired`.

### tls.hostname_mismatch

The certificate is not valid for this name. The sentence lists DNS and IP subject alternative names. A URI on the certificate is not copied into the sentence.

### tls.self_signed

The server presented a self-signed certificate. Trust it with `--cacert` only when that is intentional.

### tls.untrusted

The certificate does not chain to a trusted root. A TLS-intercepting proxy or a private CA needs its root in the trust store or in `--cacert`.

### tls.incomplete_chain

The server sent an incomplete chain. This tool does not fetch the missing intermediate from AIA.

### tls.no_trust_store

There is no trust store to verify against. Install the system roots, or pass `--cacert`.

### tls.plain_http

The peer spoke plain HTTP on a TLS port.

### tls.protocol_version

The peers could not agree on a TLS version. TLS 1.0 and 1.1 can still complete and are `tls.legacy_protocol`, not this failure.

### tls.no_shared_cipher

The peers have no shared cipher suite.

### tls.alert

The server aborted the handshake with a TLS alert. The sentence does not copy the alert text. Read the TLS row.

### tls.closed

The peer closed the connection during the handshake.

### tls.timeout

The handshake timed out. That is not a certificate error.

### tls.no_certificate

The server sent no certificate.

### tls.other

The handshake or the certificate check failed and did not match a more specific TLS code.

### tls.failed

TLS did not start. Read the TLS row.

### tls.unclassified

The TLS phase failed or warned without an outcome code. Read the TLS row.

### tls.expiring

The certificate expires within 30 days. Renew it. The connection can still succeed. A legacy protocol negotiated at the same time is named in the same sentence.

### tls.legacy_protocol

The server negotiated TLS 1.0 or 1.1.

### tls.partial

At least one address passed TLS and at least one did worse. The sentence names up to three and the problem on each. The TLS row and HTTP use a good address. Check the certificate and TLS configuration on each address named: a renewal or a deploy may have missed it. When every address fails, the code is the failure itself.

### tls.insecure

`--insecure` downgraded a verification failure to a warning. The sentence names the underlying problem. Treat the run as incomplete for trust and hostname. When the underlying problem is expiry, the clock wording from `tls.expired` is included.

### http.status_401

The server refused the caller. Check the `Authorization` header passed with `-H`. This tool does not keep cookies.

### http.status_403

The server refused the caller. Check the application's access rules.

### http.status_404

The path was not found. The phases that passed are named in the sentence.

### http.status_429

The server asked the client to slow down. A `Retry-After` header is mentioned and its value is not copied.

### http.status_500

The application returned an error. Check upstream application and server logs.

### http.status_502

A gateway or the upstream failed. Check the proxy or upstream.

### http.status_503

When DNS, TCP, and TLS passed, the sentence is: "From this host, DNS, TCP and TLS succeeded. The endpoint returned a server error." Next step: "check upstream application and server logs." If one of those phases did not pass, the sentence does not claim it succeeded. A `Retry-After` header adds a next step and is not copied.

### http.status_504

A gateway or the upstream failed. Check the proxy or upstream.

### http.status_4xx

The server returned a client error that is not 401, 403, 404, or 429.

### http.status_5xx

The endpoint returned a server error that is not 500, 502, 503, or 504. Check upstream application and server logs.

### http.status_3xx

`--no-follow` stopped on a redirect. Run again without it if the next hop is what you need.

### http.status_other

The server returned a status outside the classes above.

### http.downgrade

A redirect left HTTPS for cleartext HTTP. Treat anything after that hop as exposed. When the final status is also a warning, the status is primary and this code is secondary.

### http.insecure

A later hop's certificate failed verification and `--insecure` kept the request going. This run did not establish trust for that hop. When the same row is also a status warning, the status is primary and this code is secondary.

### http.timeout

No response headers arrived before the deadline.

### http.refused

A later connection was refused. A refusal of the original target is a TCP row, and HTTP is then skipped.

### http.redirect_loop

The redirects repeat. This tool does not keep cookies, so a login redirect can look like a loop.

### http.hop_limit

The chain exceeded `--max-redirects`. `--max-redirects 0` follows nothing, which is different from `--no-follow`.

### http.tls

A redirect target failed TLS. There is no separate TLS row for that host.

### http.dns

A redirect target was not resolved.

### http.failed

The HTTP request failed and did not match a more specific code.

### http.unclassified

The HTTP phase failed or warned without an outcome code. Read the HTTP row. The sentence does not quote it.

### Observations

`obs.slow_dns` is a lookup over 500ms. `obs.slow_tls` is a handshake over three times the TCP connect time, and at least 50ms. `obs.slow_processing` is server time (first byte minus that connect) over twice the connect, and at least 500ms. Connect time itself is not an observation. `obs.proxy` names `HTTP_PROXY`, `HTTPS_PROXY`, or `NO_PROXY` when one of them is set: netdiag connected directly, and the customer's client may use a proxy. `obs.date_skew` says how far this clock is from the server Date header when that gap is over five minutes and an expired or not-yet-valid certificate sentence has not already said so. `obs.no_local_ipv6` says this host has no IPv6 route, so IPv6 addresses were not tried. It is recorded when IPv4 connected. It does not change a status or the exit code. The `tcp.no_local_ipv6` failure already states that fact, and does not repeat it as an observation. `obs.cert_differs` says the addresses presented different leaf certificates. That is normal during a renewal or behind a mixed set of servers, so it does not change a status.

## Worked examples

`make e2e` runs each of these names through `app.Run` against the fault server, with `--dns-server` pointed at that server and `--cacert` pointed at its CA. `make demo` scripts a short narrative from the same registry. Names use the `.test` TLD. A few human reports are checked as text; the rest are checked on the JSON fields and the exit code.

| Scenario | What you see | Diagnosis | Exit |
| --- | --- | --- | --- |
| `dns-nxdomain` | DNS FAIL, later phases SKIP | `dns.nxdomain` | 2 |
| `dns-nodata` | name exists, no addresses | `dns.nodata` | 2 |
| `dns-servfail` | resolver failure | `dns.servfail` | 2 |
| `dns-refused` | resolver refused the query | `dns.refused` | 2 |
| `dns-silence` | no DNS answer before the deadline | `dns.timeout` | 2 |
| `dns-cname-loop` | CNAME records point at each other | `dns.cname_loop` | 2 |
| `dns-truncated` | truncated UDP answer, completed over TCP | `ok` | 0 |
| `dns-cname` | CNAME chain that resolves | `ok` | 0 |
| `dns-a-only` | A record, no AAAA | `ok` | 0 |
| `dns-aaaa-only` | AAAA only; skipped when the IPv6 listener did not bind | `ok` | 0 |
| `dns-dual` | A and AAAA; skipped when the IPv6 listener did not bind | `ok` | 0 |
| `tcp-refused` | nothing is listening | `tcp.refused` | 2 |
| `tcp-blackhole` | full accept queue; Linux only, and only when DNS answers with loopback | `tcp.timeout` | 2 |
| `tcp-drop` | iptables DROP; skipped unless `--packet-drop` installed the rule | `tcp.timeout` | 2 |
| `tcp-v6-blackhole` | AAAA is dropped, A connects; skipped unless the IPv6 drop rule is installed | `tcp.v6_no_response` | 1 |
| `tcp-reset` | RST after the TCP handshake | `tls.closed` | 2 |
| `tls-expired` | leaf notAfter is in the past | `tls.expired` | 2 |
| `tls-not-yet-valid` | leaf notBefore is in the future | `tls.not_yet_valid` | 2 |
| `tls-self-signed` | leaf signed itself | `tls.self_signed` | 2 |
| `tls-wrong-host` | certificate is for another name | `tls.hostname_mismatch` | 2 |
| `tls-incomplete-chain` | intermediate was not sent | `tls.incomplete_chain` | 2 |
| `tls-plain-http` | HTTP bytes on the TLS port | `tls.plain_http` | 2 |
| `tls-mixed-address` | IPv4 serves a valid certificate and IPv6 an expired one; skipped when the IPv6 listener did not bind | `tls.partial` | 1 |
| `tls-cert-differs` | each family serves its own valid certificate; adds `obs.cert_differs`; skipped when the IPv6 listener did not bind | `ok` | 0 |
| `tls-legacy` | TLS 1.0; the client warns and still fetches | `tls.legacy_protocol` | 1 |
| `tls-no-cipher` | no cipher in common | `tls.no_shared_cipher` | 2 |
| `tls-alert` | fatal alert | `tls.alert` | 2 |
| `tls-reset-handshake` | RST during the handshake | `tls.closed` | 2 |
| `tls-stall` | handshake that never finishes | `tls.timeout` | 2 |
| `http-200` | loopback HTTPS 200 | `ok` | 0 |
| `http-cross-origin` | 301 to another host, then 200 | `ok` | 0 |
| `http-same-origin` | 301 to another path | `ok` | 0 |
| `http-loop` | redirect to the same URL | `http.redirect_loop` | 2 |
| `http-downgrade` | https redirect to http | `http.downgrade` | 1 |
| `http-401` | 401 | `http.status_401` | 1 |
| `http-403` | 403 | `http.status_403` | 1 |
| `http-404` | 404 | `http.status_404` | 1 |
| `http-429` | 429 and Retry-After | `http.status_429` | 1 |
| `http-500` | 500 | `http.status_500` | 1 |
| `http-502` | 502 | `http.status_502` | 1 |
| `http-503` | 503 and Retry-After | `http.status_503` | 1 |
| `http-504` | 504 | `http.status_504` | 1 |
| `http-close-redirect` | Connection: close, then 200 | `ok` | 0 |
| `http-stall` | no response bytes | `http.timeout` | 2 |
| `http-reset-body` | RST after a partial response | `http.failed` | 2 |
| `hostile` | bidi in `Server`, escape and bidi in the certificate subject; neither survives the report | `ok` | 0 |
| `canary` | token in `Location` and `X-Request-Id`, cookie in `Set-Cookie`; the report shows `REDACTED` and not the secret | `ok` | 0 |

`http-200`, `dns-nxdomain`, and `http-503` are the three human-text examples. Timings in those checks are not part of the comparison.

## A list of URLs

`netdiag check --file urls.txt` prints one row per URL and ends with a comparison. A row that did not pass shows its diagnosis code and sentence. Look the code up above, or run `netdiag check` on that URL for the full report.

The last lines compare the results. "Every URL failed the same way" means at least two hosts failed, nothing succeeded, and every code is the same. Start with this machine: its resolver, route, proxy, or firewall. "Every failure has the same code" means other URLs did not fail, so look for something the failing hosts share, such as a certificate, a load balancer, or a network. Neither line proves a common cause. They say where to look first.

A SKIP row means Ctrl-C arrived before that URL finished. URLs that had not started are listed too and were not contacted.

## JSON

`--json` is the same check as the human report. stdout is one JSON document and a trailing newline. stderr is empty unless the command line was wrong or the report could not be written. `--pretty` indents with two spaces. With `--file`, stdout is one compact document per line, in file order, and `exit_code` in each is for that URL. The comparison is not printed, and `--pretty` is a usage error.

Read `diagnosis` the same way as the sentences at the bottom of the human report. `diagnosis.code` is the primary cause (`http.status_503`, `tcp.v6_timeout`, `ok`). `diagnosis.primary` is the sentence. `next_steps` is the `Next:` lines. `secondary` is "Also noteworthy". `observations` do not change `status` or `exit_code`.

`status` is FAIL if any phase failed, otherwise INCOMPLETE if the run was cancelled, otherwise WARN if any warned, otherwise PASS. SKIP does not move it. INCOMPLETE means the run was cancelled and no phase failed: `interrupted` is true and `exit_code` is 130. A failure that is not the cancellation stays exit 2. A warning does not keep status WARN once the run is cancelled, because exit 130 already outranks a warning.

`phases` is always dns, tcp, tls, http, in that order. A phase that did not run is SKIP with a reason in `details.reason`. Every duration in the document is an integer number of microseconds, truncated toward zero: `duration_us` on the phase, and the timers inside `details` (`ttfb_us`, `total_us`, `grace_us`, query `duration_us`, hop `dns_us` / `connect_us` / `tls_us` / `ttfb_us`). `skew_us` is signed (local clock minus the Date header). A loopback run of a few milliseconds stays visible; integer milliseconds would have rounded the fast phases to 0. There is no `_ms` field.

`options.insecure` is the `--insecure` flag. `options.show_query` means query values were kept; token shapes are still `REDACTED`. `options.dns_degraded` means the system resolver could not tell NXDOMAIN from NODATA. `options.family` is `v4` or `v6` when `--ipv4` or `--ipv6` was set, and empty otherwise. The human banners are not printed in this mode.

In the TCP details, `attempts` has one entry per address, `winner_address` is the one that connected first, and `addresses_omitted` counts addresses over the limit. In the TLS details, `address` is the one the other fields describe. `addresses` lists every handshake when more than one address connected, with its status, class, and certificate fingerprint.

`target.url` and `target.host` are redacted. `host.ipv6_route` is a boolean about this machine: a UDP connect found a route to global IPv6. It is always present. `tool.version` is the build's `git describe` string, or `dev` when the binary was not linked with it.

Every result code and diagnosis code is listed in [docs/schema/codes.v1.txt](schema/codes.v1.txt). The fields are [docs/schema/report.v1.json](schema/report.v1.json). Ignore unknown fields. A renamed or removed field or code is a new `schema_version`.

```bash
netdiag check --json https://api.example.com > report.json
status=$?
jq -r '.diagnosis.primary' report.json
test "$status" -lt 2
```

Exit 2 fails the script. Exit 1 (warnings, including HTTP 503) does not, unless you also test `status`.

## Insecure mode

`--insecure` still verifies the certificate. A verification failure becomes a warning, and a handshake that does not complete stays a failure. The banner must be visible without relying on color. Treat that run as incomplete for any question about trust or hostname.
