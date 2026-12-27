# Frequently Asked Questions

**Q: How is DNSieve different from Pi-hole or AdGuard Home?**

Pi-hole and AdGuard Home maintain local block lists that must be downloaded, stored, and periodically refreshed. DNSieve relies primarily on upstream resolvers (such as Quad9 or Cloudflare for Families) that perform threat-intelligence filtering on their end, so there is no list management overhead by default. For cases where upstream filtering does not cover specific domains, DNSieve also supports an optional local blacklist -- it is disabled by default and entirely opt-in. The trade-off is that DNSieve's blocking scope is primarily as broad (or narrow) as your chosen upstream providers, extended only by what you explicitly add to the local blacklist.

**Q: Can I use DNSieve together with Pi-hole?**

Yes. The recommended topology is Pi-hole in front:

```
Clients -> Pi-hole (port 53) -> DNSieve -> [Quad9, Cloudflare, ...]
```

In Pi-hole's *Settings -> DNS*, set a Custom upstream DNS server pointing at
DNSieve (e.g. `127.0.0.1#5353` on the same host). You get Pi-hole's ad-list
blocking plus DNSieve's multi-provider filtering.

Alternatively, run DNSieve in front with Pi-hole as one upstream
(`Clients -> DNSieve -> [Pi-hole, Quad9, ...]`) so Pi-hole's list decisions
participate in the block-consensus.

> [!WARNING]
> In that second topology, Pi-hole's own upstream must NOT point back to
> DNSieve, or queries loop indefinitely. Give Pi-hole one separate
> non-blocking resolver (e.g. `8.8.8.8`).

---

**Q: Does DNSieve do DNSSEC validation?**

No. DNSieve is a forwarding proxy and does not validate DNSSEC signatures. However:

- DO=1 is always set on every upstream query so DNSSEC-capable upstreams return
  signed records even when the client did not request DNSSEC.
- When multiple upstreams respond, DNSieve prefers a DNSSEC response (RRSIG or
  AD=1) over an unsigned one.
- Signatures and proofs are passed through for validating clients.

See [DO Bit](protocol.md#do-bit-rfc-3225).

**Q: Is DNSieve a recursive resolver?**

No. DNSieve is a forwarding proxy. It does not walk the DNS tree itself -- it
forwards every query to the configured upstream resolvers and returns their answers.

**Q: Why is the default port 5353 instead of 53?**

Port 53 needs elevated privileges on most systems, so DNSieve defaults to
5353 and runs without them. To use 53, set `port = 53` under
`[downstream.plain]` and grant the privilege
([how](troubleshooting.md#permission-denied-binding-to-port-53)).

**Q: How does block-consensus work?**

On a cache miss, DNSieve fans out every query to all configured upstreams
concurrently. If any upstream signals the domain is blocked, DNSieve returns
a blocked response -- the strictest upstream always wins. See
[docs/protocol.md -- Consensus Algorithm](protocol.md#consensus-algorithm) for
the full algorithm.

**Q: What does a "blocked" response look like to clients?**

The default `"null"` mode returns NOERROR with 0.0.0.0 (A) or :: (AAAA), so
connections fail at once. Other modes and the optional Extended DNS Error:
[Blocking Mode](configuration.md#blocking-mode) and
[Blocked Response Format](protocol.md#blocked-response-format).

**Q: How long does DNSieve wait for the upstreams?**

A block is returned as soon as any upstream sends one. An allowed answer waits
for every upstream, up to `upstream_settings.timeout_ms` (default: 2000 ms), so a
fast upstream that allows a domain can never win over a slower one that blocks
it. An upstream that misses the timeout is skipped for that query and the answer
is not cached. See
[docs/configuration.md -- Timeout](configuration.md#timeout-timeout_ms).

**Q: What happened to `min_wait_ms`?**

It was removed in v1.4.0. It only limited how long an early block could end the
wait: a block that arrived after it waited for the slowest upstream. A block now
ends the wait whenever it arrives, and `timeout_ms` alone bounds the wait. A
config file that still sets it gets a "Deprecated setting" warning; delete the
line.

**Q: How many upstream servers should I configure?**

Two or three is the recommended sweet spot. More upstreams give complementary
coverage but increase startup time (each is speed-tested at launch) and add a
small amount of base latency to every query. DNSieve emits a warning if you
configure more than three.

**Q: How do I reduce the number of upstream queries?**

- Don't list the same provider twice as separate upstreams (say its DoH and
  DoT addresses): every lookup would query both. List them as
  [several servers of one upstream](configuration.md#several-servers-for-one-provider-servers-strategy)
  instead, and set a `strategy`: the default, `fastest`, also queries both.
  [Reducing upstream queries](configuration.md#reducing-upstream-queries)
  says which to pick.
- Keep the [cache](caching.md) on: a cache hit sends no query at all.
- Keep `blocking.block_all_types` on (the default): once a name is blocked
  for A, AAAA or HTTPS, its other types are answered as blocked without a
  query. Turn on `blocking.wait_for_same_name` too to save the AAAA and HTTPS
  lookups a browser sends with A, at the cost of some latency for names that
  are not blocked
  ([details](configuration.md#a-block-applies-to-the-whole-name)).
- Names reserved for local use (`localhost`, `local`, `home.arpa`, reverse
  lookups of private addresses) are answered by DNSieve itself
  ([local zones](configuration.md#local-zones)) and never reach a provider.

**Q: Does DNSieve support serving DoH or DoT to clients?**

Yes. Enable the `[downstream.dot]` and/or `[downstream.doh]` listeners in your
config and provide a TLS certificate under `[downstream.tls]`. DoH can also run in plaintext
HTTP mode (`use_plaintext_http = true`) behind a reverse proxy. See
[docs/configuration.md -- Downstream Listeners](configuration.md#downstream-listeners).

**Q: Can I always allow, or always block, a domain myself?**

Yes. Names in the [whitelist](configuration.md#whitelist) skip the blocking
upstreams and go to a non-blocking resolver; names in the
[blacklist](configuration.md#blacklist) are blocked without asking any
upstream. Both are off by default and read plain-text list files with
wildcards (`*.example.com`) and hot reload.

**Q: How do I stop Firefox or iCloud Private Relay from bypassing DNSieve?**

Both check a name first and switch to their own encrypted DNS unless the
network says no. Add the names to the blacklist:

```
use-application-dns.net
mask.icloud.com
mask-h2.icloud.com
```

- `use-application-dns.net` is Mozilla's canary domain: Firefox then keeps
  its default DoH off. Users who turned DoH on themselves are not affected.
- `mask.icloud.com` and `mask-h2.icloud.com` are the names Apple documents
  for networks that must see DNS traffic. Apple devices then show that
  Private Relay is off for this network.

Firefox and Apple only treat NXDOMAIN or an empty answer as "no". The
default `blocking.mode = "null"` answers 0.0.0.0, which they take as "yes",
so this works only with `mode = "nxdomain"` or `"nodata"`. Chrome and Edge
have no canary: they upgrade only to the DoH of the resolver they already
use, and [DDR](configuration.md#discovery-of-designated-resolvers-rfc-94619462)
lets them upgrade to DNSieve itself. Apps that use a
resolver's IP address directly need a firewall rule.

**Q: How does the cache background refresh work?**

When a client asks for an entry with less than `renew_percent` (default 10%)
of its TTL left, DNSieve answers from the cache and refreshes it in the
background. See [Background Refresh](caching.md#background-refresh).

**Q: Do I need to restart DNSieve to change the config?**

Yes, for `config.toml`. Whitelist and blacklist files reload on their own
([hot reload](configuration.md#hot-reload)).

**Q: Can I run multiple DNSieve instances on the same machine?**

Yes. Use `--cfgfile` to point each instance at a different config file with
different listener ports, and use a unique label during `--install` so each
instance gets a distinct service name.

**Q: Does DNSieve support IPv6?**

Yes. The default `listen_addresses = ["0.0.0.0", "::"]` listens on both, and
upstreams can be reached over either
([IPv4 and IPv6](configuration.md#ipv4-and-ipv6-listening)).

**Q: How do I test that blocking is working?**

Use a domain known to be blocked by your upstream providers. For example,
Quad9 blocks `malware.testcategory.com`:

```bash
dig @127.0.0.1 -p 5353 malware.testcategory.com A
```

In the default `"null"` mode, look for `status: NOERROR` and a `0.0.0.0`
answer record. With `blocking.ede_code = 15`, the OPT pseudo-section also has
an `EDE: 15 (Blocked)` line.

**Q: How do I check which upstreams are fastest for my location?**

Run the built-in speed test:

```bash
./dnsieve --speed
./dnsieve --speed example.com,example.net
./dnsieve --speed example.com/TXT+NS,isitblocked.org
```

Without domains it queries 10 built-in ones, for A and AAAA unless a domain
names its types after `/`. It prints latency per upstream and per domain,
the block signal each upstream matched, and the TLS each negotiated.

**Q: Does DNSieve log which domains are blocked?**

Yes, in two ways:

- **Text mode**: set `log_level_stdout = "debug"` (or `log_level_file`) to
  see every query, cache hit/miss, per-upstream result, and the final
  decision -- including blocked domains. Default `info` text mode does not
  log per-query lines.
- **JSON mode** (`log_level_stdout = "json"`): a structured `dns_query`
  event is emitted for every query, with `decision.blocked` and the block
  source. See [docs/logging.md](logging.md).
