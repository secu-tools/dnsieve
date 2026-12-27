# Logging

DNSieve supports two output formats (text and JSON) and can write to stdout and/or a rotating file independently.

---

## Configuration

The `[logging]` keys are in [configuration.md](configuration.md#logging).
`log_level_stdout` and `log_level_file` take:

| Value   | Format | Min level | Notes                                         |
|---------|--------|-----------|-----------------------------------------------|
| `json`  | JSON   | INFO      | Newline-delimited JSON; one object per line   |
| `debug` | Text   | DEBUG     |                                               |
| `info`  | Text   | INFO      | **Default**                                   |
| `warn`  | Text   | WARN      |                                               |
| `error` | Text   | ERROR     |                                               |
| `off`   | -      | -         | Disables this output entirely                 |

The two outputs are independent -- e.g. text INFO to stdout and JSON to a file:

```toml
log_level_stdout = "info"
log_level_file   = "json"
```

---

## Text format

```
LEVEL | YYYY/MM/DD HH:MM:SS [module] message
```

Examples:

```
INFO  | 2025/07/01 14:30:00 [server] Plain DNS (UDP) listening on 127.0.0.1:5353
WARN  | 2025/07/01 14:30:12 [server] Slow upstream[0] https://dns.quad9.net/dns-query took 1807ms to resolve example.com.
```

Text outputs carry operational messages (startup, warnings, errors). The
`debug` level adds per-query cache and upstream detail; structured per-query
events are JSON-only.

---

## JSON format

When `log_level_stdout` or `log_level_file` is set to `json`, each log line is
a self-contained JSON object followed by a newline (`\n`).

### Top-level fields (all events)

> **Presence:** `always` = present in every event of this type; `optional` = omitted when false, zero, empty, or not applicable. For boolean fields, absent means `false`.

| Field       | Type   | Presence | Description                                      |
|-------------|--------|----------|--------------------------------------------------|
| `timestamp` | string | always   | RFC 3339 Nano timestamp (UTC)                    |
| `level`     | string | always   | `DEBUG`, `INFO`, `WARN`, `ERROR`                 |
| `type`      | string | always   | `general`, `dns_query` or `stats`                |
| `module`    | string | always   | Internal component (`server`, `upstream`, ...)   |
| `message`   | string | always   | Human-readable summary                           |
| `dns`       | object | optional | Per-query structured fields; only for `dns_query` events (see below) |
| `stats`     | object | optional | The statistics report; only for `stats` events (see [Statistics report](#statistics-report)) |

### `dns` object (`dns_query` events only)

The `dns` object groups all per-query fields. It contains five sub-objects:
`request`, `upstream`, `decision`, `cache`, and `response`.

`response` is populated for all `dns_query` events **except background refresh
events** (see below), and records what the client actually received, regardless
of whether the answer came from an upstream server, the local cache, or a block
decision. The other sub-objects provide context for *how* that answer was
produced.

#### `dns.request`

| Field              | Type    | Presence | Description                                           |
|--------------------|---------|----------|-------------------------------------------------------|
| `ip`               | string  | optional | Client IP address. Absent for background refresh queries. |
| `port`             | number  | optional | Client source port. Absent for background refresh queries. |
| `protocol`         | string  | optional | `plain`, `doh`, `dot`. Absent for background refresh queries. |
| `domain`           | string  | always   | Queried domain name in Punycode/ACE form as it appears in the DNS wire format (e.g. `xn--bcher-kva.example` for an internationalized label). The trailing dot is stripped. |
| `qtype`            | string  | always   | DNS query type (`A`, `AAAA`, `MX`, ...)               |
| `qclass`           | string  | always   | DNS query class (`IN`)                                |
| `do_bit`           | boolean | optional | EDNS DNSSEC OK bit set by client                      |
| `edns`             | object  | always   | EDNS0 details (see below)                             |

#### `dns.request.edns`

| Field               | Type    | Presence | Description                         |
|---------------------|---------|----------|-------------------------------------|
| `present`           | boolean | always   | Client sent an OPT record           |
| `udp_size`          | number  | optional | Advertised EDNS UDP payload size    |
| `padding_requested` | boolean | optional | Client requested EDNS padding       |

#### `dns.upstream` (array)

One element per upstream server that was queried.

| Field           | Type    | Presence | Description                                          |
|-----------------|---------|----------|------------------------------------------------------|
| `index`         | number  | always   | Zero-based upstream index                            |
| `name`          | string  | optional | The upstream's configured `name`                     |
| `address`       | string  | always   | Upstream server address without port. For DoH, the full URL (explicit port removed if present). For DoT and plain DNS, the hostname or IP. |
| `port`          | number  | optional | Upstream server port number. Common values: 53 (plain DNS), 853 (DoT), 443 (DoH). |
| `protocol`      | string  | optional | `plain`, `doh`, `dot`                                |
| `duration_ms`   | number  | always   | Query round-trip time in milliseconds                |
| `slow`          | boolean | optional | `true` when `duration_ms` exceeds `slow_upstream_ms` |
| `rcode`         | string  | optional | DNS response code (`NOERROR`, `NXDOMAIN`, ...). Absent when the upstream returned an error. |
| `blocked`       | boolean | optional | Upstream returned a blocked/sink-hole response       |
| `block_signal`  | string  | optional | The `block_signals` entry that matched, e.g. `nxdomain_no_soa`. Only when `blocked` is `true`. |
| `servfail`      | boolean | optional | Upstream failed: error, timeout, or an unmatched rcode other than NOERROR/NXDOMAIN ([details](protocol.md#block-detection)) |
| `dnssec`        | boolean | optional | Response carries DNSSEC data (RRSIG records or AD=1) |
| `resolved_ips`  | array   | optional | Resolved IP addresses in the answer section          |
| `answer_count`  | number  | optional | Number of records in the answer section              |
| `ede_code`      | number  | optional | Extended DNS Error info code (RFC 8914). Common codes: 0=Other, 2=SERVFAIL error, 15=Blocked, 22=No Reachable Authority |
| `ede_text`      | string  | optional | Human-readable extra text accompanying the EDE code  |
| `nsid`          | string  | optional | Name Server Identifier (RFC 5001) -- UTF-8 when decodable, otherwise lowercase hex |
| `error`         | string  | optional | Error message when the upstream query failed         |
| `servers`       | array   | optional | For an upstream with [several servers](configuration.md#several-servers-for-one-provider-servers-strategy): every server asked, in the order they finished, then any still being asked. `address`, `port`, `protocol` and `duration_ms` above then describe the whole upstream lookup and the server whose answer was used. |

Each `servers` element has `address`, `port`, `protocol`, `duration_ms`,
`rcode`, `blocked`, `error` (as above, for that server alone), and
`pending: true` for a server that had not answered when another server's
answer was used; its late answer is not used.

#### `dns.decision`

| Field           | Type    | Presence | Description                                           |
|-----------------|---------|----------|-------------------------------------------------------|
| `blocked`       | boolean | always   | Query was blocked                                     |
| `block_source`  | string  | optional | `upstream`, `name` (an upstream block of another record type of the name; see [blocking](configuration.md#a-block-applies-to-the-whole-name)), `blacklist`, or `whitelist`. Only when `blocked` is `true`. |
| `cacheable`     | boolean | always   | Response was stored in the cache                      |
| `all_responded` | boolean | optional | All configured upstreams returned a response          |
| `rcode`         | string  | always   | Final DNS response code returned to the client        |
| `shared`        | boolean | optional | This query did not ask the upstreams itself: an identical query was already waiting for them, and this one got a copy of its answer (see [caching.md](caching.md#sharing-identical-upstream-lookups)). `upstream` then lists that query's results, and `cacheable` is `false` because that query's lookup stored the answer. |
| `turned_away`   | boolean | optional | No upstream was asked because the [lookup limit](configuration.md#lookup-limit-max_concurrent_lookups) was reached; the reply is SERVFAIL. |
| `recent_failure` | boolean | optional | No upstream was asked because the same lookup had [just failed](caching.md#failed-lookups-rfc-9520); the reply is SERVFAIL. |

#### `dns.cache`

| Field                          | Type    | Presence | Description                                      |
|--------------------------------|---------|----------|--------------------------------------------------|
| `ttl_sec`                      | number  | always   | Original TTL of the cached entry (seconds)       |
| `ttl_remaining_sec`            | number  | always   | Remaining TTL at the time of this query          |
| `ttl_remaining_pct`            | number  | always   | `ttl_remaining_sec / ttl_sec * 100`, rounded to 2 decimal places |
| `blocked`                      | boolean | optional | Cached entry is a blocked response               |
| `whitelisted`                  | boolean | optional | Cached entry was whitelisted                     |
| `background_refresh_triggered` | boolean | optional | A background re-query was queued: the entry, still fresh, is inside its `renew_percent` refresh window |
| `dnssec`                       | boolean | optional | Cached entry carries DNSSEC data (RRSIG records or AD=1) |
| `stale`                        | boolean | optional | An expired entry was served (RFC 8767 serve-stale, see [caching.md](caching.md#serve-stale-rfc-8767)); `ttl_remaining_sec` is then 0 |
| `stale_sec`                    | number  | optional | How long the stale entry had been expired (seconds) |
| `stale_reason`                 | string  | optional | Why it was served: `upstreams failed`, `client response timer`, `recent failure` (inside the `stale_recheck` window) or `upstream lookup limit reached` |

#### `dns.response`

The authoritative record of what was returned to the client. Present for all
`dns_query` events except background refresh queries, regardless of whether the
answer came from upstream, cache, or a local block decision.

| Field             | Type    | Presence | Description                                                         |
|-------------------|---------|----------|---------------------------------------------------------------------|
| `rcode`           | string  | always   | DNS response code sent to the client (`NOERROR`, `NXDOMAIN`, ...)  |
| `answer_count`    | number  | optional | Number of records in the answer section                             |
| `ips`             | array   | optional | IP addresses from A/AAAA records in the answer -- present only for address queries with at least one resolved address |
| `truncated`       | boolean | optional | `true` when the TC bit was set -- client should retry over TCP      |
| `ad`              | boolean | optional | Authentic Data bit -- DNSSEC validation succeeded (RFC 4035)        |
| `rrsig`           | boolean | optional | Response contains at least one RRSIG record in Answer or Authority  |
| `ede_code`        | number  | optional | Extended DNS Error info code (RFC 8914) in the response to the client |
| `ede_text`        | string  | optional | Extra text accompanying the EDE code                                |
| `authority_count` | number  | optional | Number of records in the Authority section. Non-zero for NXDOMAIN responses that include a SOA record |

**Why `response` alongside `upstream[].resolved_ips`?**

`upstream[].resolved_ips` shows what each individual upstream returned in a
fan-out. `dns.response.ips` shows what the client received. These differ when:
- The answer came from cache (no `upstream` array at all)
- Multiple upstreams were queried and only the best response was forwarded
- A block decision replaced the upstream answer with a sinkhole or NXDOMAIN

---

## JSON examples

> Each event is written as a single line in actual log output (NDJSON).
> The `dns_query` examples below are formatted across multiple lines for
> readability.

### Startup banner and general messages

When `log_level_stdout = "json"`, the startup banner is emitted as individual
JSON events instead of plain text, keeping stdout as valid JSON from the first
line. A JSON parser or log aggregator will receive well-formed JSON throughout.

```
{"timestamp":"2025-07-01T14:30:00.000000001Z","level":"INFO","type":"general","module":"server","message":"DNSieve - DNS Filtering Proxy - 1.2.0.1012 (afeb8f3)"}
{"timestamp":"2025-07-01T14:30:00.000000002Z","level":"INFO","type":"general","module":"server","message":"Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)"}
{"timestamp":"2025-07-01T14:30:00.000000003Z","level":"INFO","type":"general","module":"server","message":"https://github.com/secu-tools/dnsieve"}
{"timestamp":"2025-07-01T14:30:00.000000004Z","level":"INFO","type":"general","module":"server","message":"Plain DNS (UDP) listening on 127.0.0.1:5353"}
```

In text mode, the banner is printed to stderr before any log output.

### Successful DNS query (resolved via upstream)

```json
{
  "timestamp": "2025-07-01T14:30:12.123456789Z",
  "level": "INFO",
  "type": "dns_query",
  "module": "server",
  "message": "example.com. A -> rcode=NOERROR",
  "dns": {
    "request": {
      "ip": "192.168.1.10",
      "port": 54321,
      "protocol": "plain",
      "domain": "example.com",
      "qtype": "A",
      "qclass": "IN",
      "do_bit": false,
      "edns": {
        "present": true,
        "udp_size": 4096,
        "padding_requested": false
      }
    },
    "upstream": [
      {
        "index": 0,
        "address": "https://dns.quad9.net/dns-query",
        "port": 443,
        "protocol": "doh",
        "duration_ms": 45,
        "rcode": "NOERROR",
        "blocked": false,
        "dnssec": false,
        "resolved_ips": ["9.9.9.9"],
        "answer_count": 1
      }
    ],
    "decision": {
      "blocked": false,
      "cacheable": true,
      "all_responded": true,
      "rcode": "NOERROR"
    },
    "response": {
      "rcode": "NOERROR",
      "answer_count": 1,
      "ips": ["9.9.9.9"]
    }
  }
}
```

### Cache hit

```json
{
  "timestamp": "2025-07-01T14:30:13.000000001Z",
  "level": "INFO",
  "type": "dns_query",
  "module": "server",
  "message": "example.com. A -> cache hit",
  "dns": {
    "request": {
      "ip": "192.168.1.10",
      "port": 54322,
      "protocol": "plain",
      "domain": "example.com",
      "qtype": "A",
      "qclass": "IN",
      "edns": {
        "present": true,
        "udp_size": 4096
      }
    },
    "cache": {
      "ttl_sec": 300,
      "ttl_remaining_sec": 247,
      "ttl_remaining_pct": 82.33
    },
    "response": {
      "rcode": "NOERROR",
      "answer_count": 1,
      "ips": ["9.9.9.9"]
    }
  }
}
```

### Blocked domain (upstream block)

The upstream result shows the EDE the upstream sent. The response shows
DNSieve's own EDE, sent only with `blocking.ede_code` set (15 here).

```json
{
  "timestamp": "2025-07-01T14:30:14.000000001Z",
  "level": "INFO",
  "type": "dns_query",
  "module": "server",
  "message": "evil.example.com. A -> blocked by dns.quad9.net:53 (ede:15)",
  "dns": {
    "request": {
      "ip": "192.168.1.10",
      "port": 54323,
      "protocol": "plain",
      "domain": "evil.example.com",
      "qtype": "A",
      "qclass": "IN",
      "edns": {
        "present": false
      }
    },
    "upstream": [
      {
        "index": 0,
        "address": "https://dns.quad9.net/dns-query",
        "port": 443,
        "protocol": "doh",
        "duration_ms": 38,
        "rcode": "NOERROR",
        "blocked": true,
        "block_signal": "ede:15",
        "answer_count": 1,
        "ede_code": 15,
        "ede_text": "Blocked (dns.quad9.net)"
      }
    ],
    "decision": {
      "blocked": true,
      "block_source": "upstream",
      "cacheable": true,
      "all_responded": true,
      "rcode": "NOERROR"
    },
    "response": {
      "rcode": "NOERROR",
      "ede_code": 15,
      "ede_text": "Blocked (https://dns.quad9.net/dns-query)"
    }
  }
}
```

### Background refresh upstream query

When `renew_percent > 0`, a near-expiry cache entry is served to the client
and a background goroutine re-queries upstreams to refresh the cache. When
the refresh completes, a `dns_query` event is emitted with the upstream
results and the caching decision.

The `response` field is **absent** -- the client already received their answer
from the cache. The background query only updates the cache for future
requests. The `message` field includes `background-refresh` to distinguish
these events from normal client-driven queries.

The `request` sub-object contains only the domain name and query type; it has
no `ip`, `port`, or `protocol` because there is no associated network
connection.

```json
{
  "timestamp": "2025-07-01T14:30:23.500000001Z",
  "level": "INFO",
  "type": "dns_query",
  "module": "server",
  "message": "example.com. A -> background-refresh rcode=NOERROR",
  "dns": {
    "request": {
      "domain": "example.com",
      "qtype": "A",
      "qclass": "IN",
      "edns": {
        "present": false
      }
    },
    "upstream": [
      {
        "index": 0,
        "address": "https://dns.quad9.net/dns-query",
        "port": 443,
        "protocol": "doh",
        "duration_ms": 31,
        "rcode": "NOERROR",
        "resolved_ips": ["9.9.9.9"],
        "answer_count": 1
      }
    ],
    "decision": {
      "blocked": false,
      "cacheable": true,
      "all_responded": true,
      "rcode": "NOERROR"
    }
  }
}
```

---

## Statistics report

DNSieve keeps running totals of what it has done and writes them to the log
as a statistics report:

- **At shutdown**, always.
- **On demand**, when the process receives `SIGUSR1` (not on Windows):
  `kill -USR1 <pid>`, `docker kill --signal=USR1 <container>` or
  `systemctl kill --signal=USR1 dnsieve`. The report does not reset the
  totals.
- **Every `stats_interval` seconds**, when that `[logging]` setting is above 0
  (default 0: off). An interval with no queries is skipped, so an idle server
  does not fill its log.

The report is written at INFO level, so it is hidden when both outputs are
set to `warn` or above. Counting costs a few atomic increments per query; the
report itself is built only when it is written.

### Text form

Docker, journald and most log collectors store each output line as its own
record, so the text report is a short block of self-contained lines, one
topic each. Every line starts with `stats` (easy to grep) and an aligned
label, and counters that are 0 are left out:

```
INFO  | 2026/12/12 23:11:19 [server] stats ===== DNSieve statistics (shutdown, uptime 3d 4h 12m) =====
INFO  | 2026/12/12 23:11:19 [server] stats queries    : 125,431 total (0.4/s) | blocked 18,204 (14.5%) | NXDOMAIN 2,301 | SERVFAIL 12
INFO  | 2026/12/12 23:11:19 [server] stats answers    : cache 86,598 | upstream 17,825 | blocked 18,204 (upstream 15,100, cache 2,804, blacklist 300) | failed 12
INFO  | 2026/12/12 23:11:19 [server] stats cache      : hit ratio 72.9% (89,402 hits, 33,229 misses) | entries 9,812/10,000 | inserted 41,203 | evicted 4,120 | expired 22,001
INFO  | 2026/12/12 23:11:19 [server] stats refresh    : started 3,201 | updated 3,150 | skipped 37 | failed 14
INFO  | 2026/12/12 23:11:19 [server] stats upstream   : 33,229 lookups, 68,131 queries sent | 1,204 lookups shared | ~181,212 queries saved | peak 37/4,096 at once
INFO  | 2026/12/12 23:11:19 [server] stats latency    : avg 18 ms | p50 ~0.04 ms | p95 ~61 ms | p99 ~140 ms | cache avg 0.03 ms | upstream avg 52 ms, max 1,980 ms
INFO  | 2026/12/12 23:11:19 [server] stats upstream 1 : Quad9 (adaptive) | 33,229 lookups, 34,902 queries | avg 39 ms, max 1,980 ms | blocked 9,102 | timeouts 1
INFO  | 2026/12/12 23:11:19 [server] stats server 1.1 : Quad9 https://dns.quad9.net/dns-query (doh) | 1,675 queries | avg 58 ms, max 1,204 ms | blocked 455
INFO  | 2026/12/12 23:11:19 [server] stats server 1.2 : Quad9 dns.quad9.net:853 (dot) | 33,227 queries | avg 39 ms, max 1,980 ms | blocked 9,101 | timeouts 4 | slow 310
INFO  | 2026/12/12 23:11:19 [server] stats upstream 2 : https://security.cloudflare-dns.com/dns-query (doh) | 33,229 queries | avg 38 ms, max 1,204 ms | blocked 6,201
INFO  | 2026/12/12 23:11:19 [server] stats clients    : udp 120,301 | tcp 210 | dot 4,100 | doh 820
INFO  | 2026/12/12 23:11:19 [server] stats process    : goroutines 42 | heap 18.4 MB | sys 31.0 MB | go1.27.5
INFO  | 2026/12/12 23:11:19 [server] stats last 1h    : 1,820 queries (0.5/s) | hit ratio 74.0% | blocked 12.1%
```

| Line | What it shows |
|------|---------------|
| `queries` | Client queries since start, the average rate, how many were blocked, and the error response codes sent. |
| `answers` | How each query was answered: from the cache, from the upstreams, blocked (and by what), via the whitelist, failed (SERVFAIL, no upstream answered), `stale` (an expired entry served because the upstreams could not answer in time, see [serve-stale](caching.md#serve-stale-rfc-8767)), `recent failure` (SERVFAIL because the same lookup had [just failed](caching.md#failed-lookups-rfc-9520)), `turned away` (SERVFAIL because the [lookup limit](configuration.md#lookup-limit-max_concurrent_lookups) was reached), rejected (malformed or unsupported), DDR, or `local` (a [local zone](configuration.md#local-zones) answer). A stale blocked reply counts as blocked, shown as `stale` in the blocked breakdown; `name` in the breakdown counts the blocks of another record type of the name, applied without asking the upstreams (see [blocking](configuration.md#a-block-applies-to-the-whole-name)). |
| `cache` | Hit ratio: queries answered from the cache out of those the cache could have answered (blacklisted, rejected and DDR queries never reach it). A stale answer counts as a miss: the cache had nothing fresh. `evicted` counts live entries dropped to make room: if it grows quickly, raise `max_entries`. `expired` counts entries removed after their TTL. |
| `refresh` | Background refreshes (`renew_percent`): started, stored a fresh answer, found the name `now blocked`, `skipped` (answer not cacheable, or the lookup limit was reached), `failed` (no upstream answered), `shared` (joined a client lookup already in flight). |
| `upstream` | Lookups sent to every upstream (client misses and refreshes) and the upstream queries they made; client misses that shared a lookup already in flight (a refresh that does is counted under `refresh` instead); and an estimate of the upstream queries saved by cache hits and sharing; the most lookups in flight at once, against the [lookup limit](configuration.md#lookup-limit-max_concurrent_lookups); and `turned away`, lookups not started because the limit was reached. |
| `latency` | Time from receiving a query to having the reply ready, not counting the network time to the client. Percentiles are estimates (within about 20%). |
| `upstream N` | Each upstream in priority order. With [several servers](configuration.md#several-servers-for-one-provider-servers-strategy): its strategy, the lookups sent to it and the queries its servers got for them, the average and slowest time to its answer, and the lookups it blocked, answered with SERVFAIL, failed (`errors`) or timed out on. Each lookup counts once, by the answer used, however many servers were asked. With a single server, the line has that server's counters instead. |
| `server N.M` | Server M of upstream N: queries, average and slowest reply, and the queries it blocked, answered with SERVFAIL, failed (`errors`), timed out on, or answered slower than `slow_upstream_ms`. With `fastest`, a block counts for every server that returned it. |
| `whitelist` | The whitelist resolver, when enabled. |
| `clients` | Replies by client transport. |
| `process` | Goroutines and memory in use. |
| `last ...` | Only from the second report on: the same key rates since the previous report. |

### JSON form

JSON outputs get one `stats` event per report instead of the text lines:

```json
{
  "timestamp": "2026-12-13T05:11:38.764438Z",
  "level": "INFO",
  "type": "stats",
  "message": "DNSieve statistics (shutdown)",
  "module": "server",
  "stats": {
    "reason": "shutdown",
    "uptime_sec": 273120,
    "queries": {
      "total": 125431, "per_second": 0.4, "blocked": 18204, "blocked_pct": 14.5,
      "by_answer": {"cache": 86598, "upstream": 17825, "blocked_upstream": 15100, "blocked_cache": 2804,
                    "blocked_name": 0, "blacklist": 300, "whitelist_cache": 0, "whitelist_lookup": 0,
                    "upstream_failed": 12, "stale": 0, "blocked_stale": 0, "turned_away": 0,
                    "recent_failure": 0, "rejected": 3, "ddr": 0, "local": 0},
      "by_rcode": {"NOERROR": 123118, "NXDOMAIN": 2301, "SERVFAIL": 12},
      "by_protocol": {"udp": 120301, "tcp": 210, "dot": 4100, "doh": 820}
    },
    "cache": {"enabled": true, "hits": 89402, "misses": 33229, "hit_ratio_pct": 72.9, "entries": 9812,
              "max_entries": 10000, "inserted": 41203, "evicted": 4120, "expired": 22001, "invalidated": 0},
    "refresh": {"started": 3201, "updated": 3150, "now_blocked": 0, "skipped": 37, "failed": 14, "shared": 0},
    "upstream": {
      "fan_outs": 33229, "queries_sent": 68131, "shared": 1204, "saved": 181212,
      "lookup_limit": 4096, "peak_in_flight": 37, "turned_away": 0,
      "upstreams": [
        {"name": "Quad9", "strategy": "adaptive", "lookups": 33229, "queries": 34902, "answered": 24126,
         "blocked": 9102, "servfail": 0, "errors": 0, "timeouts": 1, "avg_ms": 39.4, "max_ms": 1980.4},
        {"lookups": 33229, "queries": 33229, "answered": 27028,
         "blocked": 6201, "servfail": 0, "errors": 0, "timeouts": 0, "avg_ms": 38.1, "max_ms": 1204.2}
      ],
      "servers": [
        {"upstream_index": 0, "name": "Quad9", "address": "https://dns.quad9.net/dns-query", "protocol": "doh",
         "queries": 1675, "answered": 1220, "blocked": 455, "servfail": 0, "errors": 0, "timeouts": 0, "slow": 0,
         "avg_ms": 58.3, "max_ms": 1204.1},
        {"upstream_index": 0, "name": "Quad9", "address": "dns.quad9.net:853", "protocol": "dot",
         "queries": 33227, "answered": 24122, "blocked": 9101, "servfail": 0, "errors": 0, "timeouts": 4, "slow": 310,
         "avg_ms": 39.2, "max_ms": 1980.4},
        {"upstream_index": 1, "address": "https://security.cloudflare-dns.com/dns-query", "protocol": "doh",
         "queries": 33229, "answered": 27028, "blocked": 6201, "servfail": 0, "errors": 0, "timeouts": 0, "slow": 122,
         "avg_ms": 38.1, "max_ms": 1204.2}
      ]
    },
    "latency_ms": {"avg": 18.2, "p50": 0.041, "p95": 61.3, "p99": 140.2, "cache_avg": 0.031,
                   "upstream_avg": 52.1, "upstream_max": 1980.9},
    "process": {"goroutines": 42, "heap_mb": 18.4, "sys_mb": 31, "go_version": "go1.27.5"},
    "since_last_report": {"seconds": 3600, "queries": 1820, "per_second": 0.5, "hit_ratio_pct": 74, "blocked_pct": 12.1}
  }
}
```

`reason` is `shutdown`, `signal` or `interval`. `whitelist` (`queries`,
`shared`, `errors`, `avg_ms`) is present when the whitelist is enabled, and
`since_last_report` from the second report on. `upstreams` has one entry per
upstream and `servers` one per server; a server's `upstream_index` is the
zero-based position of its upstream in `upstreams`. `name` appears when one is
configured, and `strategy` when the upstream has several servers.

---

## Use with log aggregators

Because each line is a self-contained JSON object you can feed the log
directly into any log aggregator that understands newline-delimited JSON
(NDJSON).

**Grafana Loki** (`promtail` pipeline example):

```yaml
pipeline_stages:
  - json:
      expressions:
        level: level
        type: type
  - labels:
      level:
      type:
```

**Elasticsearch / Filebeat** (`filebeat.yml` input):

```yaml
filebeat.inputs:
  - type: log
    paths:
      - /var/log/dnsieve/*.log
    json.keys_under_root: true
    json.add_error_key: true
```

**Splunk** (HEC JSON source type): set the source type to `_json` and Splunk
will automatically index all top-level fields including the nested `dns` object.

