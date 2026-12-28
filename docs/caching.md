# Cache Design and Behavior

The DNSieve response cache: structure, TTL handling, eviction, background
refresh, and the whitelist caching design.

For configuration options (`max_entries`, `min_ttl`, `blocked_ttl`,
`renew_percent`) see [configuration.md](configuration.md#cache). For where
the cache sits in the query pipeline see
[configuration.md -- Query Processing Order](configuration.md#query-processing-order).

## Overview

DNSieve keeps a single in-memory cache shared by all query paths, keyed by
the DNS question (name + type + class, plus the CD bit). Each entry stores the wire-format
response plus metadata (expiry, Blocked / Whitelisted / DNSSEC flags).

- **Single cache**: whitelist, blocked, and general responses share one map,
  one TTL/eviction policy.
- **Wire-format storage**: serving a cached entry unpacks a fresh copy, so
  callers can never mutate the cache.
- **Proactive refresh**: a background goroutine re-queries upstreams before
  an entry expires.
- **Memory-bounded**: at `max_entries`, an expired entry is evicted if there
  is one, otherwise a rarely used one (see [Eviction Policy](#eviction-policy)).

### Memory sizing

Each entry uses roughly 500-1500 bytes depending on response size:

| max_entries | Approximate memory | Suitable for                    |
|-------------|--------------------|---------------------------------|
| 10,000      | 5-15 MB            | ~20 users, 30 devices (default) |
| 50,000      | 25-75 MB           | ~100 users, 200 devices         |
| 100,000     | 50-150 MB          | ~500 users, 1000 devices        |

> [!NOTE]
> `renew_percent` also controls when upstream hostnames are re-resolved for
> `upstream_ttl` modes 0 and N>0. See
> [configuration.md](configuration.md#upstream-re-resolution-upstream_ttl).

## Cache Key Format

```
<lowercased-fqdn>/<qtype>/<qclass>[/CD][/ECS=<prefix>]
```

Example: `example.com./A/IN`, or `example.com./A/IN/CD` for a CD=1 query.

- **Case-insensitive**: names are lowercased (RFC 4343), ASCII letters only.
- **Type-segregated**: A and AAAA for the same name are separate entries.
- **CD-segregated**: a CD=1 query asks the upstream to skip DNSSEC
  validation, so its answer is never served to CD=0 clients (RFC 4035 s4.7).
- **ECS-segregated**: in ECS `forward` mode, answers are kept per client
  subnet.
- **Shared across the DO bit**: upstreams are always asked with DO=1, so one
  entry serves both; DNSSEC records are removed per client on the way out.
- **Unknown types/classes**: encoded numerically as `TYPEn`/`CLASSn`.

## Entry Structure

| Field        | Type       | Description                                       |
|--------------|------------|---------------------------------------------------|
| `Data`       | `[]byte`   | Wire-format packed DNS message                    |
| `Blocked`    | `bool`     | Entry represents a blocked response               |
| `Whitelisted`| `bool`     | Entry was resolved via the whitelist resolver     |
| `DNSSEC`     | `bool`     | Stored response carries DNSSEC data (RRSIG or AD=1) |
| `ExpiresAt`  | `time.Time`| Expiry time                                       |
| `InsertedAt` | `time.Time`| Insertion time                                    |

## TTL Handling

How long DNSieve keeps an entry:

- **Normal responses**: `cached_ttl = max(min(all Answer/Authority TTLs, 7 days), min_ttl)`.
  Responses without such records (e.g. NODATA without an SOA) use `min_ttl`.
  The 7-day cap (604800 seconds) is RFC 8767 section 4: a record TTL with
  the high-order bit set counts as a large positive value, then is capped.
  `min_ttl` applies to a TTL of 0 too, so such an answer is cached for
  `min_ttl` but never served stale; set `min_ttl = 0` to not cache it.
- **Blocked responses**: always cached for `blocked_ttl`, regardless of the
  upstream TTL. (Local blacklist hits bypass the cache entirely; see below.)
  With `blocking.block_all_types` (the default), a block also stores one
  entry for the whole name (per CD bit, like every entry), which answers its
  other record types as blocked for `blocked_ttl` (see
  [configuration](configuration.md#a-block-applies-to-the-whole-name)).
- A lifetime of 0 means the response is not cached. It still replaces the
  entry the cache had, which is removed.

The upstream TTL above is the one the reply carries, except that the SOA of a
negative answer counts for at most its MINIMUM (RFC 2308 section 5), and the
`Age` of a DoH reply is taken off every TTL (RFC 8484 section 5.1).

What clients get:

- **Fresh answers**: `max(upstream TTL, client_min_ttl)` per record.
- **Unconfirmed answers** (an upstream failed, or they disagree on whether the
  name exists): `min(upstream TTL, stale_ttl)` per record. `client_min_ttl`
  and `negative_min_ttl` do not apply.
- **Cache hits**: `max(min(upstream TTL, max(1, seconds left)), client_min_ttl)`
  per record. An upstream TTL of 0 stays 0 without a minimum, and
  `client_min_ttl` can outlast the entry.
- **Negative answers (NXDOMAIN / NODATA)**: the SOA TTL is raised to
  `negative_min_ttl` (its MINIMUM too, for clients without DNSSEC).
- **Blocked replies**: `client_blocked_ttl`, capped at the seconds left.
- **DoH `Cache-Control`**: `max-age` is the lowest TTL sent; for a reply with no answers, never above its SOA MINIMUM.

> [!TIP]
> `min_ttl` stops short CDN TTLs from causing bursts of upstream queries;
> `client_min_ttl` does the same for clients. Too high serves outdated data.

## Eviction Policy

When the cache is full and a new entry arrives, an expired entry is removed
if there is one, otherwise one that is rarely asked for. Names clients keep
asking for stay cached, whatever their TTL.

Eviction only happens when the cache is full: the `evicted` counter in the
[statistics report](logging.md) shows whether it ever is.

## Background Refresh

When `renew_percent > 0` and a served entry has less than that percentage of
its TTL remaining, DNSieve re-queries upstreams in the background while the
cached answer is returned immediately. Example: `renew_percent = 10` with a
300-second TTL triggers a refresh when under 30 seconds remain.

- **Deduplicated**: at most one refresh goroutine per cache key. A refresh
  also joins a client lookup already in flight for the same key, and client
  misses join a refresh's (see below).
- **Path-aware**: whitelisted domains are refreshed via the whitelist
  resolver (entry stays `Whitelisted=true`); all others go through the
  normal fan-out with block-consensus.
- **Safe**: the result is committed only when cacheable (a block, or all
  upstreams responded with no NXDOMAIN disagreement). Otherwise the old
  entry keeps serving until it expires, and is not refreshed again for
  `stale_recheck` seconds. When no upstream answered, it is also a
  [failed lookup](#failed-lookups-rfc-9520).

## Failed Lookups (RFC 9520)

When no upstream gives a usable answer (errors, timeouts, SERVFAIL, REFUSED and
other failure rcodes), the failure is remembered for `failure_ttl` seconds
(default 2). Until then the same query gets SERVFAIL, or a stale answer if there
is one, without asking the upstreams again.

- The time doubles with each failure in a row, up to `stale_recheck` (default
  30 seconds): 2, 4, 8, 16, 30, 30...
- Any usable answer ends it. So does a pause: a failure more than
  `stale_recheck` seconds after the last one was forgotten starts at
  `failure_ttl` again.
- It covers one cache key (name, type, class, CD bit and forwarded ECS subnet).
  The whitelist resolver's failures are kept apart from the other upstreams'.
- At most 4096 failures are kept, in memory only, and none with the cache
  disabled. They are no cache entries: a failure never replaces an answer.
- Lookups turned away by the
  [lookup limit](configuration.md#lookup-limit-max_concurrent_lookups) are not
  failures.

## Serve-Stale (RFC 8767)

With `serve_stale = true` (the default), an answer that has expired is kept for up to
`stale_max_age` seconds. It is served only when the upstreams cannot give a
fresh one; normal queries are unaffected.

When the cache has nothing fresh for a query, DNSieve asks the upstreams as
usual. It falls back to the expired entry when:

- **The upstreams fail**: every upstream errors or times out, or the lookup
  is not usable (SERVFAIL, REFUSED, FORMERR and other rcodes that are
  neither NOERROR nor NXDOMAIN, or an NXDOMAIN disagreement). The failed
  lookup leaves the entry as it was (section 4).
- **The client response timer runs out** (`stale_client_timeout_ms`, off
  when 0): the client gets the expired entry instead of waiting, and the
  lookup carries on in the background; its answer is cached when it arrives
  (sections 5 and 7). Without an expired entry the client waits as usual.
- **A recent lookup failed** (`stale_recheck`, default 30 seconds): the
  expired entry is served at once and the upstreams are not asked again for
  that name until the window passes (section 5). A failed background
  refresh starts the window too.
- **The [lookup limit](configuration.md#lookup-limit-max_concurrent_lookups)
  is reached**: the expired entry is served instead of SERVFAIL. This is
  not an upstream failure, so it starts no recheck window.

A stale reply:

- carries the cached records with every TTL set to `stale_ttl` (default 30,
  never 0; section 4). `client_min_ttl`, `client_blocked_ttl` and
  `negative_min_ttl` do not apply to it. DoH `max-age` is the same value, or
  the SOA MINIMUM when that is lower and there are no answers.
- carries Extended DNS Error 3 (Stale Answer), or 19 (Stale NXDOMAIN Answer)
  for a cached NXDOMAIN (RFC 8914), when the client sent EDNS.
- has AD cleared: the data was validated when cached, not now.
- keeps a blocked entry blocked: an expired block is served as a stale
  block, so blocked names stay blocked while the upstreams are down.

An expired entry is never used:

- when the query has RD (Recursion Desired) cleared (section 5);
- when any of its answer or authority records had a TTL of 0, even if
  `min_ttl` kept it cached (section 7);
- once it has been expired for longer than `stale_max_age` (section 5); it
  is then removed;
- by the whitelist path unless the whitelist resolver stored it, and by the
  normal path unless the normal upstreams stored it.

An NXDOMAIN from the upstreams is an answer, not a failure: it replaces the
cached data (section 4).

Settings and defaults: [configuration.md](configuration.md#cache). RFC 8767 suggests a maximum stale timer of 1 to 3 days and a client response
timer of 1.8 seconds. The recheck timer is capped at 5 minutes (RFC 2308
section 7); below 30 seconds DNSieve warns. A client response timer at or
above the upstream `timeout_ms` never fires, and DNSieve warns about that
too.

An entry kept for serve-stale still uses a slot: with a full cache it is
evicted before any live entry, so serve-stale does not push out answers
still in use. In the [statistics report](logging.md) stale replies count as
cache misses and appear as `stale` (and `blocked stale`).

## Whitelist Caching Design

Whitelist-resolved responses live in the same cache, distinguished by the
`Whitelisted=true` flag -- no duplicate storage, one eviction policy, one
invalidation pass.

On the whitelist path the cache is checked first. A hit is served only when
`entry.Whitelisted == true`; any other entry (e.g. an outdated blocked entry
not yet invalidated after a reload) is ignored and the whitelist resolver is
queried, overwriting the outdated entry. If a stored entry fails to unpack, a
warning is logged and the resolver is queried fresh.

## Cache Invalidation on Whitelist Hot-Reload

After each successful whitelist reload, a background goroutine removes every
entry whose stored `Whitelisted` flag disagrees with the domain's current
whitelist membership:

| Cached state      | Now in whitelist | Action     |
|-------------------|------------------|------------|
| Whitelisted=true  | yes              | Keep       |
| Whitelisted=true  | no               | **Remove** |
| Whitelisted=false | no               | Keep       |
| Whitelisted=false | yes              | **Remove** |

The membership check uses full wildcard matching (`*.example.com` covers the
apex and all subdomains at any depth), so adding or removing a wildcard
correctly invalidates deep-subdomain entries. CD and ECS variants and all
query types for a domain are covered by the same pass.

Invalidation is selective (only changed domains), runs off the hot path, and
holds the write lock only for an in-memory scan -- a few milliseconds even on
large caches. Races around the reload window are benign: a query landing
between the list swap and the invalidation either re-queries the whitelist
resolver (and overwrites the entry) or briefly serves the still-correct old
response.

> [!NOTE]
> If a domain is in both the whitelist and the blacklist, the whitelist wins:
> it is checked earlier in the pipeline.

## Blacklist and Cache

Locally-blacklisted domains bypass the cache in both directions: no read (an
outdated non-blocked entry can never override the blacklist) and no write
(blacklist edits take effect on the next query without any cache flush).
The per-query cost is one O(1) hash lookup.

If you want blocked domains cached, use upstream-level blocking instead --
upstream block responses ARE cached with `blocked_ttl`.

## Sharing Identical Upstream Lookups

On a cache miss DNSieve asks every upstream. When several clients ask for
the same uncached name at the same moment, only the first query asks the
upstreams; the others wait for its answer and each gets a copy. That
happens when a popular entry expires, when a client retries while a slow
upstream is still answering, and after a restart or cache flush.

- **Same question only**: queries share a lookup when they have the same
  cache key (name, type, class, CD bit and, in ECS `forward` mode, client
  subnet) and would send the same upstream query (a client asking for NSID
  in `forward` mode gets its own lookup). A and AAAA for one name are
  separate.
- **Short-lived**: a lookup is shared only while it is in flight, at most
  the upstream timeout. It is not a second cache: once the answers arrive,
  the first query caches the result as usual and the lookup is forgotten.
- **Per-client replies**: every client gets its own copy of the answer, with
  its own ID, question spelling, TTLs and EDNS options. A shared block is
  turned into each client's own blocked reply.
- **Whitelist too**: identical whitelisted misses share one whitelist
  resolver query. One client disconnecting does not cancel a shared query.
- **Counted**: the [statistics report](logging.md#statistics-report) shows
  `lookups shared` and the upstream queries saved; in JSON mode a client
  answered this way has `decision.shared = true`.
- **Limited**: only lookups that actually ask the upstreams count toward the
  [lookup limit](configuration.md#lookup-limit-max_concurrent_lookups);
  queries that share one do not.

## Thread Safety

A single `sync.RWMutex` protects the entry map, the expiry heap and the
eviction state: read lock for `Get`, write lock for `Put`, `Flush`, and
`InvalidateIf`. In-flight background refreshes are tracked in a separate
lock-free `sync.Map`. Concurrent `Put` calls for
the same key are safe -- last writer wins with a complete entry. Statistics
counters (inserted, evicted, expired, invalidated, refreshes started) are
atomic and need no lock.

## Edge Cases

- **Wildcard scope**: `*.abc.example.com` covers `abc.example.com` and its
  subdomains only -- never `example.com` or siblings. A broader wildcard
  already in the list makes adding a narrower one a no-op.
- **Wildcard depth**: matching walks up the labels of the queried name (at
  most 127), so unlimited subdomain depth is safe.
- **Empty whitelist**: with no entries loaded, all `Whitelisted=true` entries
  are invalidated on reload.
- **`max_entries = 0`** (or cache disabled): the constructor falls back to a
  10,000-entry cache, but no reads or writes happen when
  `cache.enabled = false`.
- **`renew_percent = 0`**: no background refresh; entries expire and the next
  query goes upstream.
- **Serve-stale off**: an expired entry is removed when it is next looked up
  (or evicted), and a failed lookup gives SERVFAIL.
- **`max_bytes` below the size of one answer**: the newest answer is kept even
  if it is larger than the limit by itself. `max_entry_bytes` caps a single
  answer.

## Diagnostic Logging

Set `log_level_stdout = "debug"` (or `log_level_file`) to see per-query cache
activity: hits with `ttl=`/`rtl=` (original/remaining seconds), misses,
background-refresh start/success/failure, stale answers (with how long the
entry has been expired and why it was served), and warnings for entries that
fail to unpack. A stale answer served because every upstream failed is also
logged as a warning.
Whitelist reload invalidation logs the removed-entry count at info level
when non-zero.

In JSON mode a `dns_query` event is also emitted when a background refresh
completes; it carries the upstream results and caching decision but no
`response` field (the client was already answered from cache). See
[logging.md](logging.md#background-refresh-upstream-query).
