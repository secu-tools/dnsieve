# Protocol Details

## Overview

DNSieve operates as a DNS proxy, accepting queries from downstream clients
and forwarding them to upstream DNS servers. It supports three protocols on
both sides:

- **Plain DNS** -- UDP/TCP on port 53
- **DNS-over-TLS (DoT)** -- RFC 7858 / RFC 8310, port 853
- **DNS-over-HTTPS (DoH)** -- RFC 8484, port 443

## Upstream Protocols

### DNS-over-HTTPS (DoH)

- Implementation follows RFC 8484
- Uses HTTP/2 POST with `Content-Type: application/dns-message`
- DNS query ID is set to 0 in wire format per section 4.1
- Responses are unpacked from `application/dns-message` body
- TLS per the [TLS profile](configuration.md#tls-profiles); by default TLS 1.3
  with post-quantum key exchange preferred
- Per-upstream certificate verification (configurable)
- One automatic retry on unexpected EOF: HTTP keep-alive connections can be
  closed by the server between requests; since `net/http` does not retry POST
  automatically, the client retries once if the error is EOF and the context
  is still valid

### DNS-over-TLS (DoT)

- Implementation follows RFC 7858 / RFC 8310
- Standard DNS TCP wire format (2-byte length prefix) over TLS
- Default port: 853
- TLS `ServerName` extracted from address for SNI
- TLS per the [TLS profile](configuration.md#tls-profiles)
- Connections are pooled and pipelined (RFC 7766): up to 32 queries share one
  connection, and replies are matched to queries by ID in whatever order they
  arrive. A connection that drops fails over every query on it to a fresh
  connection once.

### Plain DNS (UDP/TCP)

- Standard UDP queries with automatic TCP fallback on truncation
- Default port: 53 (appended automatically when the upstream address has no port)

## Downstream Protocols

### Plain DNS Server

Listens on UDP and TCP simultaneously on the configured address/port.
Standard DNS wire format. No encryption.

### DoT Server

Serves DNS-over-TLS. Requires a TLS certificate (shared `[downstream.tls]` config).
TLS per the [TLS profile](configuration.md#tls-profiles).

### DoH Server

Serves DNS-over-HTTPS on the `/dns-query` path. Supports:
- **POST** -- `Content-Type: application/dns-message`, body is raw DNS wire.
  The media type is parsed per RFC 2045: MIME parameters (e.g. `charset=utf-8`)
  and case differences (e.g. `Application/DNS-Message`) are accepted.
- **GET** -- `?dns=<base64url>` parameter with base64url-encoded DNS query
  (unpadded, RFC 8484 s6; `=` padding is tolerated). Anything else is HTTP 400.
- **JSON API** -- `?name=<domain>&type=<type>` with `Accept: application/dns-json` (Google JSON DNS API compatible).
  A Unicode name is looked up in its Punycode (`xn--`) form; one that IDNA 2008
  does not allow, such as an emoji, gets HTTP 400 (RFC 5891).
  `type` is a name, a number or `TYPEnnn`. Names use the escapes `\\` and `\DDD`
  (RFC 1035 s5.1); a name with a dot inside a label gets HTTP 400. Record data
  is zone file text, or `\# <length> <hex>` for types without one (RFC 3597).
  `?do=` and `?cd=` set the DO and CD bits; `?edns_client_subnet=` is
  handled by the [ECS mode](#ecs-rfc-7871) like a wire client's ECS.
- **OPTIONS** -- CORS preflight responses; CORS headers are sent only to
  origins listed in `downstream.doh.cors_allow_origins` (none by default)

Can run in plaintext HTTP mode (`use_plaintext_http = true`) for
reverse proxy setups.

Over HTTPS, HTTP/2 is offered through ALPN (`h2`, then `http/1.1`), as
RFC 8484 s5.2 recommends and DDR advertises. TLS per the
[TLS profile](configuration.md#tls-profiles).

Cache-Control header behaviour per RFC 8484 s5.1:
- Answers and blocked replies: `public, max-age=<lowest TTL sent>`, capped at the SOA MINIMUM when there are no answers (RFC 8484 s5.1)
  ([TTL handling](caching.md#ttl-handling))
- Other rcodes and HTTP errors: `no-store`
- Every DoH response carries `Vary: Accept` (JSON and wire share a URL).

## Query Header Handling

Answers are cached and shared by every client, so no client decides what the
upstream is asked beyond the question itself:

- The upstream query is built by DNSieve: opcode QUERY, RD=1, a random ID
  (RFC 5452). Only the client's CD and AD bits are passed on; CD is part of
  the cache key. The reply carries the client's own RD and CD bits.
- An upstream reply is used only if its question matches the query
  (RFC 5452 s9.1).

### Request checks

Every listener (UDP, TCP, DoT, DoH) checks a query the same way and answers
without contacting an upstream:

| Query | Reply |
|---|---|
| Not a query (QR=1) | Ignored (DoH: HTTP 400) |
| More than 8 records after the question (counted from the header) | NOTIMP for an opcode other than QUERY, else FORMERR, before the records are read |
| Opcode other than QUERY | NOTIMP |
| Not exactly one question (RFC 9619) | FORMERR |
| More than one OPT record (RFC 6891 s6.1.1) | FORMERR |
| EDNS version above 0 | BADVERS |
| Malformed ECS option (RFC 7871 s6) | FORMERR |
| Records that cannot be parsed | FORMERR |
| Header or question that cannot be parsed | No reply (DoH: HTTP 400) |

These replies carry an OPT record with the client's DO bit when the query had
one. The exceptions are a query the DNS library cannot parse (two OPT records,
an unparsable record or ECS option) and one refused from its header, whose
records are never read: their replies have no OPT record.

Before these checks, a query must come from an address in
`access_control.allow` and be within the client's rate limit
(`downstream.rate_limit`): over it, a UDP query is dropped or, every Nth
time, answered with an empty truncated reply; a TCP, DoT or DoH query gets
REFUSED.

## EDNS0 Processing

DNSieve rebuilds the OPT record from scratch when forwarding queries to
upstream servers (RFC 6891). The client's OPT record is never forwarded
verbatim.

### Buffer Size (RFC 9715)
- UDP queries: advertise 1232-byte payload size
- TCP queries: advertise 65535-byte payload size
- Responses exceeding 1232 bytes over UDP are truncated (TC=1)

### DO Bit (RFC 3225)
- DO=1 is always set on every upstream query, regardless of whether the client
  requested DNSSEC. This ensures that upstreams which support DNSSEC return signed
  records (RRSIG) and the Authenticated Data (AD) bit, which DNSieve uses for
  DNSSEC-preference selection (see below).
- The DO bit in the response to the client reflects the client's original request.
- The AD bit is sent only if the query set DO or AD (RFC 6840 s5.8). JSON
  replies always report it.
- A client that did not set DO gets no RRSIG, NSEC, DNSKEY or NSEC3 records,
  unless it asked for that type (RFC 3225 s3).
- DO=0 and DO=1 queries share one cache entry; DNSSEC records are removed per
  client when the reply is written.

### ECS (RFC 7871)
- Configurable: strip (default), forward, or substitute with a fixed subnet
- forward: only a public client subnet (or /0) is passed on, and answers
  are cached per subnet (RFC 7871 s7.3).
- The option sent upstream has host bits cleared and SCOPE 0.
- A reply carries ECS only in forward mode, to a client that sent one.
- substitute: use a public subnet; some upstreams answer REFUSED to private
  ones, which counts as a block by default.

### Cookies (RFC 7873)

Configurable via `privacy.cookies.mode`: `"strip"` or `"reoriginate"`
(default: `"reoriginate"`). Cookie state is kept per upstream.

#### strip mode

All COOKIE EDNS0 options are removed from queries forwarded to upstreams and
from responses sent back to clients. No cookie state is maintained.

#### reoriginate mode

The proxy acts as the DNS cookie originator on behalf of clients:

- The client's own cookies are always discarded and never forwarded.
- The proxy generates a stable 8-byte client cookie per upstream
  (`crypto/rand`, in-memory only, regenerated on restart) and includes it in
  every upstream query, together with the most recently received server
  cookie for that upstream (validated to 8-32 bytes per RFC 7873 s4.1).
- All COOKIE options are stripped from responses before they reach clients.

> [!NOTE]
> BADCOOKIE (RCODE 23) responses are treated as a server error and excluded
> from consensus; the proxy does not retry with a fresh cookie. This only
> matters when an upstream rotates its cookie secret -- the next query drops
> the outdated server cookie and normal operation resumes.

### NSID (RFC 5001)
- Configurable: strip (default), forward, or substitute with proxy's own ID
- Sent only to clients that request it (RFC 5001 s2.2)

### Padding (RFC 7830 / RFC 8467)

The proxy handles EDNS(0) Padding in two directions:

**Client padding (inbound)**

Client padding is never forwarded upstream. A client that sends PADDING
over DoT or DoH gets a reply padded to 468-byte blocks. Unencrypted
transports are never padded (RFC 7830 s6).

| Condition                              | Server response padding          |
|----------------------------------------|----------------------------------|
| Client sent PADDING over DoT or DoH    | Added (468-byte blocks, random)  |
| Client sent PADDING over plain UDP/TCP | Not added                        |
| Client did not send PADDING            | Not added                        |

**Upstream padding (outbound)**

`privacy.padding.upstream_padding` (default `true`) pads queries to DoT and
DoH upstreams to 128-byte blocks (RFC 8467 s4.1).

**Randomisation (RFC 8467 s3)**

Both upstream queries and client responses add a random jitter of 0 to
(block-1) bytes before block alignment, so the same DNS message produces a
different wire size on each request, defeating cross-query size correlation.
Padding bytes are all zeros (RFC 7830 recommendation).

### TCP Keepalive (RFC 7828)
- TCP and DoT replies to EDNS clients carry the connection's idle timeout,
  `tcp_keepalive.client_timeout_sec`.
- DoT upstream queries carry the option without a timeout (RFC 7828 s3.2.1).
- Not used on UDP or DoH (RFC 8484 s10).

### Extended DNS Errors (RFC 8914)
- EDE options from upstream responses are forwarded to clients
- Upstream EDE codes can be block signals (see [Block Detection](#block-detection))
- Stale answers carry code 3 (Stale Answer), or 19 (Stale NXDOMAIN Answer)
  for a stale NXDOMAIN (see [Serve-Stale](#serve-stale-rfc-8767))

### Failed Lookups (RFC 9520)

- A lookup no upstream answered is not repeated for `cache.failure_ttl` seconds,
  doubling with each failure in a row up to `cache.stale_recheck` (s3.2)
- Details: [caching.md](caching.md#failed-lookups-rfc-9520)

### Serve-Stale (RFC 8767)
- With `cache.serve_stale = true` (the default), an expired answer is served when the
  upstreams fail or are slow, with TTL `stale_ttl`, AD cleared and EDE 3 or 19
- Cached lifetimes are capped at 7 days (RFC 8767 s4), with serve-stale on
  or off
- Details: [caching.md](caching.md#serve-stale-rfc-8767)

### DNAME (RFC 6672)
- If an upstream response contains a DNAME but no synthesized CNAME,
  the proxy synthesizes one per RFC 6672

### ANY Queries (RFC 8482)
- By default an ANY query is answered with one synthesized HINFO record
  (CPU `RFC8482`, empty OS; RFC 8482 s4.2) and never forwarded;
  `query_handling.any_queries` can forward them over TCP, DoT and DoH, or
  always (RFC 8482 s4.4)
- Details: [configuration](configuration.md#any-queries-any_queries-any_ttl)

### Response Scrubbing
- Upstream answers lose records that do not belong to the question before
  they are cached or sent: answer records off the CNAME/DNAME chain,
  authority records of another zone, unreferenced additional records.
  DNSSEC signatures and proofs stay with what they cover
- Details: [configuration](configuration.md#response-scrubbing-scrub_responses)

### DDR (RFC 9461/9462)
- When enabled, queries for `_dns.resolver.arpa. SVCB` are answered locally
  advertising the proxy's encrypted endpoints; with no encrypted listener or
  no `ddr.hostname`, the local zones answer NODATA (RFC 9462 s4)
- The SVCB target is `ddr.hostname`, and its A and AAAA records are in the
  additional section (RFC 9462 s4)
- Every other query under `resolver.arpa` gets NODATA from the local zones
  and is never forwarded (RFC 9462 s6.1, s6.4)
- DoT SVCB records include `alpn=dot` and `port=<port>` service parameters
- DoH SVCB records include `alpn=h2`, `port=<port>`, and `dohpath=/dns-query{?dns}`
  service parameters (RFC 9461 s4)

### Local zones (RFC 6303, RFC 6761)
- Special-use and locally served names are answered locally and never
  forwarded: `localhost` with the loopback address (RFC 6761 s6.3);
  `invalid`, `test` (RFC 6761), `local` (RFC 6762 s22.1) and `onion`
  (RFC 7686) with NXDOMAIN; `home.arpa` (RFC 8375), `service.arpa`
  (RFC 9665) and the IANA reverse zones (RFC 6303, RFC 7793) as empty zones
- Empty zone: NXDOMAIN below the apex; SOA, NS or NODATA at the apex; DS at
  the apex is resolved normally (it is the parent zone's data)
- Answers are authoritative (AA=1), never authenticated (AD=0), and carry
  the RFC 6303 s3 SOA (`nobody.invalid.`, MINIMUM 10800) for negative
  caching (RFC 2308)
- Class IN only; other classes are resolved normally
- Configurable per zone; see [configuration](configuration.md#local-zones)

## Block Detection

Each upstream response is checked against that upstream's
[`block_signals`](configuration.md#block-signals-block_signals), in order:

1. **Failure** -- TC=1, or an opcode other than QUERY.
2. **Blocked** -- matches any signal, whatever the rcode. The first match is
   logged as [`block_signal`](logging.md#dnsupstream-array).
3. **Answer** -- unmatched NOERROR or NXDOMAIN.
4. **Failure** -- any other unmatched rcode (REFUSED, SERVFAIL, ...).
   Excluded from consensus. The reply is never cached; a lookup that ends with
   no answer at all is [remembered briefly](caching.md#failed-lookups-rfc-9520).

The default set, used when `block_signals` is not set:

- `ede:15`, `ede:16`, `ede:17` -- EDE Blocked, Censored, Filtered.
- `null_ip` -- 0.0.0.0 / ::.
- `nxdomain_no_soa` -- Quad9 style; a real NXDOMAIN carries a SOA.
- `refused` -- Cloudflare's block for non-A/AAAA queries. Also used for rate
  limits, so drop it for upstreams that do not block with it.

### Consensus Algorithm

1. If **any** upstream signals blocked -> cache blocked, return blocked response,
   whether or not the others answered
2. If not blocked, among the valid responses prefer a DNSSEC response (one that
   carries RRSIG records in the Answer or Authority section, or has AD=1) over a
   plain unsigned response. The lowest-index DNSSEC response wins; if no upstream
   returned DNSSEC data, the lowest-index valid response is used.
3. If not blocked and **all** responded without error -> cache the selected response
4. If some upstreams had errors -> don't cache, return best available
5. If upstreams disagree on NXDOMAIN -> don't cache (prevents false positives)

An answer under rule 4 or 5 is sent with a TTL of at most `cache.stale_ttl`, so
clients soon ask again.

A block is returned as soon as the first upstream signals it; the other
upstreams are not waited for. Any other answer waits for every upstream, up to
`upstream_settings.timeout_ms`. An upstream that has not answered by then counts
as an error (rule 4).

An upstream with [several servers](configuration.md#several-servers-for-one-provider-servers-strategy)
is one participant: its strategy picks the servers to ask, the first usable answer
(not an error, SERVFAIL or other failure rcode) from any of its servers is
the upstream's answer, and a later answer from another of its servers is
not used. Failed and slow servers are handed over to the next server within
the same `timeout_ms`.

## Blocked Response Format

The response depends on `blocking.mode`
(see [configuration.md](configuration.md#blocking-mode)):

| Mode        | Rcode    | Answer                          | Authority                        |
|-------------|----------|---------------------------------|----------------------------------|
| `null`      | NOERROR  | `blocking.ipv4` (A, default 0.0.0.0), `blocking.ipv6` (AAAA, default ::), empty (other types) | Synthesized SOA for other types only |
| `nxdomain`  | NXDOMAIN | Empty                           | Synthesized SOA (RFC 2308 s3)    |
| `nodata`    | NOERROR  | Empty                           | Synthesized SOA (RFC 2308 s2.2)  |
| `refused`   | REFUSED  | Empty                           | None                             |

Record TTLs and the SOA MINIMUM are `cache.client_blocked_ttl`.

With `blocking.ede_code` set (default 0: none), every blocked reply carries
that Extended DNS Error (RFC 8914) with `blocking.ede_text`, e.g.
`Blocked (Quad9)`. EDE needs EDNS, so a client that sent no OPT record gets
none (RFC 6891 s7).
