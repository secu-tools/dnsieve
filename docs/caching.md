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
  is one, otherwise W-TinyLFU keeps whichever of two entries was asked for
  more often recently (see [Eviction Policy](#eviction-policy)).

### Memory sizing

Each entry uses roughly 500-1500 bytes depending on response size, plus 8
bytes for the eviction policy's frequency sketch:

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
- **Blocked responses**: always cached for `blocked_ttl`, regardless of the
  upstream TTL. (Local blacklist hits bypass the cache entirely; see below.)
  With `blocking.block_all_types` (the default), a block also stores one
  entry for the whole name (per CD bit, like every entry), which answers its
  other record types as blocked for `blocked_ttl` (see
  [configuration](configuration.md#a-block-applies-to-the-whole-name)).
- A lifetime of 0 means the response is not cached.

The cache keeps upstream TTLs unchanged. What clients get:

- **Fresh answers**: `max(upstream TTL, client_min_ttl)` per record.
- **Cache hits**: the same, capped at the seconds left (at least 1).
- **Negative answers (NXDOMAIN / NODATA)**: the SOA TTL is raised to
  `negative_min_ttl` (its MINIMUM too, for clients without DNSSEC).
- **Blocked replies**: `client_blocked_ttl`, capped at the seconds left.
- **DoH `Cache-Control`**: `max-age` is the lowest TTL sent; for a reply with no answers, never above its SOA MINIMUM.

> [!TIP]
> `min_ttl` stops short CDN TTLs from causing bursts of upstream queries;
> `client_min_ttl` does the same for clients. Too high serves outdated data.

## Eviction Policy

When the cache is full and a new entry arrives, one entry is removed:

1. An expired entry, if there is one (found through an expiry heap in
   O(log n)). Without serve-stale it would never be served again; with it,
   an expired entry is only a fallback, so it still goes before any live
   one (RFC 8767 section 6).
2. Otherwise W-TinyLFU chooses, the policy of the Caffeine library
   (Einziger, Friedman and Manes, "TinyLFU: A Highly Efficient Cache
   Admission Policy", 2017).

### How W-TinyLFU works

Entries live in one of three lists, each kept in least-recently-used order:

| List | Size | Holds |
|------|------|-------|
| window | 1% of `max_entries` (at least 1) | every new answer |
| probation | the rest of the main area | entries that left the window, and entries demoted from protected |
| protected | 80% of the main area | entries served again while on probation |

- A new answer enters the window, so a name asked for in a short burst gets a
  chance to be served from the cache.
- When the window is full, its least recently used entry moves to probation
  and becomes the **candidate**. If the cache is now over `max_entries`, the
  candidate competes with probation's least recently used entry, the
  **victim**. The one asked for more often recently stays; the other is
  evicted. On a tie the victim stays.
- A cache hit moves an entry to the front of its list. A hit on probation
  promotes the entry to protected; when protected is full, its least recently
  used entry goes back to probation.
- A refreshed or re-fetched answer keeps its key's list and position.

"Asked for more often recently" comes from a frequency sketch: a count-min
sketch of 4-bit counters (four per name, at most 15), sized at one 64-bit
word per entry. Each request that misses the cache, and each hit, adds one.
After 10 x `max_entries` counted requests every counter is halved, so
popularity from hours ago fades and the cache follows changing habits.

DNS traffic has many names asked for once: tracker subdomains, randomised
CDN hostnames, blocked replies kept for `blocked_ttl`. Each of them arrives
with a count of 1, loses to any entry asked for twice, and leaves the cache
after a brief stay in the window, so the names clients actually reuse stay
cached, whatever their TTL.

Example with `max_entries = 4` (window 1):

```
window: d        probation (newest -> oldest): c  b  a
new answer e     window: e, d moves to probation as the candidate
candidate d (asked for 1 time) vs victim a (asked for 3 times)
-> d evicted, a stays
```

### Concurrency and attacks

A cache hit does not change the lists directly. `Get` writes the hit into a
small lock-free buffer (striped, 16 slots per stripe) and keeps using the
read lock; the hits are applied under the write lock in a batch, at the next
`Put` or when a stripe fills up and the lock is free. If a stripe is full,
further hits are dropped until it is drained. That only lowers a few counts,
which the policy tolerates by design (Caffeine records reads the same way).

Clients choose the names they ask for, so the sketch is protected against
crafted names:

- Names are hashed with a random key chosen at startup (`hash/maphash`), so
  which names share sketch counters cannot be predicted from outside.
- A candidate with an estimate of 6 or more that loses is still admitted 1
  time in 128, so even a victim whose count was inflated cannot stay pinned
  in the cache (Caffeine's defence against hash flooding).

### Choices and measurements

- **Fixed window, no hill climber.** Caffeine can resize the window from the
  measured hit rate. On simulated DNS traffic (popular names with a Zipf
  distribution, names asked for once, devices polling on timers, hourly
  shifts in popular names) the adaptive window changed the hit ratio by no
  more than 0.7 points either way, so DNSieve keeps the fixed 1% window and
  the simpler code.
- **Compared on a replayed DNS-like trace** (popular names plus 30% names
  asked for once, half of them blocked, cache always full; 10,000 entries
  unless noted):

  | Eviction | Popular names only | 30% one-off names | 2,000 entries |
  |----------|--------------------|-------------------|---------------|
  | closest to expiry (earlier versions) | 39.7% | 1.4% | 1.4% |
  | SIEVE (evaluated) | 89.1% | 60.0% | 55.2% |
  | W-TinyLFU | 89.5% | 61.0% | 55.4% |

  Earlier versions evicted the entry closest to expiry, which kept blocked
  one-off names for a day while popular short-TTL names (CDNs often use 60
  seconds) were evicted first. In a wider simulation W-TinyLFU and S3-FIFO
  tied for the best average hit ratio, about 0.9 points above SIEVE and up
  to 6 points above it for devices polling on timers with a small cache;
  W-TinyLFU was chosen for its long production record (Caffeine, Apache
  Cassandra, Apache Solr).
- **Cost.** In benchmarks on a 10-core machine, a cache hit takes about
  140 ns with many goroutines reading at once (buffering the hit adds about
  20 ns over a plain flag), and an insert into a full cache about 350 ns. The
  sketch takes 8 bytes per entry (80 KB for 10,000 entries).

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
- **Safe**: the result is committed only when cacheable (all upstreams
  responded, no NXDOMAIN disagreement). On failure or SERVFAIL the old
  entry keeps serving until it expires. With serve-stale on, the failure
  also starts the failure recheck window (see below).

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
  `negative_min_ttl` do not apply to it. DoH `max-age` is the same value.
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
W-TinyLFU lists and sketch: read lock for `Get`, write lock for `Put`,
`Flush`, and `InvalidateIf`. `Get` records hits in a lock-free buffer that
is applied under the write lock (see
[Concurrency and attacks](#concurrency-and-attacks)). In-flight background refreshes
are tracked in a separate lock-free `sync.Map`. Concurrent `Put` calls for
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
  (or evicted), and a failed lookup gives SERVFAIL as before.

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
