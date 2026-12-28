# Configuration

DNSieve uses a TOML configuration file. If none exists at the
[default location](files.md#config-files) (or the `--cfgfile` path),
DNSieve offers to generate one. The generated file, with every key and its
default, is also in [default-config.toml](default-config.toml).

The file is written readable by its owner only (mode 0600), since a
listener private key (`key_base64`) can go in it. DNSieve warns at startup
if a config or key file holding a private key is readable by other users.

Changes take effect on restart; list files reload on their own
([hot reload](#hot-reload)).

## Common Changes

The defaults work as they are. Most setups change only these:

| To | Set | See |
|---|---|---|
| Use the standard DNS port | `[downstream.plain] port = 53` | [Downstream Listeners](#downstream-listeners), [port 53](troubleshooting.md#permission-denied-binding-to-port-53) |
| Pick other providers | `[[upstream]]` entries | [Upstream DNS Servers](#upstream-dns-servers) |
| Serve DoT or DoH to clients | `[downstream.dot]`, `[downstream.doh]`, `[downstream.tls]` | [Listener Certificate](#listener-certificate) |
| Serve clients outside private networks | `[access_control] allow` | [Access Control](#access-control-access_control) |
| Never block, or always block, a name | `[whitelist]`, `[blacklist]` | [Whitelist](#whitelist), [Blacklist](#blacklist) |
| Change what a blocked name returns | `[blocking] mode` | [Blocking Mode](#blocking-mode) |
| Log every query | `log_level_file = "json"` | [Logging](#logging) |

The rest of this page is the full reference.

## Upstream DNS Servers

DNSieve queries all configured upstreams concurrently. If **any**
upstream signals a domain is blocked, the blocked response is returned.
What counts as a block is set per upstream with
[`block_signals`](#block-signals-block_signals). An upstream is one
provider; it can be reached on
[several servers](#several-servers-for-one-provider-servers-strategy).

> [!TIP]
> Pick 2-3 fast providers with complementary filtering. More than 3
> upstreams slows down resolution and startup. Prefer DNSSEC-supporting
> upstreams: DNSieve prefers a DNSSEC-validated response (RRSIG or AD=1)
> over unsigned ones when selecting which answer to return.

At least one `[[upstream]]` is required; DNSieve has none built in. The
generated config sets Quad9 and Cloudflare Security, each over DoH and DoT,
with post-quantum TLS only (the `pqc` [profile](#tls-profiles)):

```toml
[[upstream]]
name = "Quad9"
tls = { profile = "pqc" }
block_signals = ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]
servers = [
  { address = "https://dns.quad9.net/dns-query", protocol = "doh" },
  { address = "dns.quad9.net:853", protocol = "dot" },
]

[[upstream]]
name = "Cloudflare Security"
tls = { profile = "pqc" }
block_signals = ["ede:15", "ede:16", "ede:17", "null_ip", "refused"]
servers = [
  { address = "https://security.cloudflare-dns.com/dns-query", protocol = "doh" },
  { address = "security.cloudflare-dns.com:853", protocol = "dot" },
]
```

A provider with a single server can be written without `servers`:

```toml
[[upstream]]
address = "https://dns.quad9.net/dns-query"
protocol = "doh"
```

Supported protocols:
- `"doh"` -- DNS-over-HTTPS (RFC 8484). Address is a full URL. Encrypted.
- `"dot"` -- DNS-over-TLS (RFC 7858). Address is `host:port` (default 853). Encrypted.
- `"udp"` -- Plain DNS over UDP with TCP fallback. Address is `host:port`. **Unencrypted** -- queries can be intercepted.

Each upstream can also set its own [TLS profile](#tls-profiles).

### Certificate Checks

By default a DoH or DoT upstream's certificate must chain to a trusted CA
and match the host name. Two keys in a [tls table](#tls-profiles) change
that:

| Key | Set in | Meaning |
|---|---|---|
| `verify_certificates` | `[upstream_settings.tls]`, an upstream's `tls`, `[whitelist.tls]` | Check the chain and host name. Default `true` |
| `cert_sha256` | `[upstream_settings.tls]`, an upstream's `tls`, `[whitelist.tls]` | SHA-256 fingerprints; the server's certificate must match one |

For a server with a self-signed certificate, turn verification off and pin
the certificate. Only the fingerprint is then checked, not the CA, host name
or expiry date:

```toml
[[upstream]]
address = "https://192.168.1.10/dns-query"
protocol = "doh"
tls = { verify_certificates = false, cert_sha256 = ["EA:0F:F2:E6:F1:BF:1A:82:2D:2E:F2:06:85:E5:7C:7E:84:0E:FE:2A:4E:C8:C7:0B:55:18:71:8B:0A:73:D0:41"] }
```

Get the fingerprint from the certificate file, or from the running server:

```bash
openssl x509 -in cert.pem -noout -fingerprint -sha256
```

```bash
openssl s_client -connect 192.168.1.10:853 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

| `verify_certificates` | `cert_sha256` | What is checked |
|---|---|---|
| `true` (default) | not set | CA chain, host name, expiry |
| `true` | set | CA chain, host name, expiry, and the fingerprint |
| `false` | set | The fingerprint only |
| `false` | not set | Nothing; DNSieve warns at startup |

- Colons and letter case are optional.
- A DoH upstream at an `http://` address is not encrypted. It needs
  `verify_certificates = false` and cannot use `cert_sha256`.
- Redirects from a DoH upstream are not followed, so these checks always apply
  to the address you configured.
- A new certificate has a new fingerprint. List both while you replace one.
- A pin in `[upstream_settings.tls]` applies to every encrypted upstream and
  the whitelist resolver. An upstream's own `cert_sha256` replaces it;
  `cert_sha256 = []` removes it.

### Upstream Name (`name`)

The label clients see in the EDE of blocked replies, when
[`blocking.ede_code`](#blocking-mode) is set. Defaults to the address; set it
to hide an account ID in the address:

```toml
[[upstream]]
address = "abc123.dns.nextdns.io:853"
protocol = "dot"
name = "NextDNS"   # clients see "Blocked (NextDNS)"
```

### Block Signals (`block_signals`)

Which responses from this upstream count as a block. Omit it to use
`default`. [How it works](protocol.md#block-detection).

```toml
[[upstream]]
address = "https://dns.quad9.net/dns-query"
protocol = "doh"
block_signals = ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]
```

| Signal                      | Matches                                                        |
|-----------------------------|----------------------------------------------------------------|
| `null_ip`                   | A `0.0.0.0` or `::` answer                                     |
| `ip:<addr>`, `ip:<cidr>`    | An answer address, e.g. `ip:127.0.0.1`, `ip:146.112.61.104/29` |
| `cname:<domain>`            | A CNAME to the domain or a subdomain                           |
| `nxdomain`                  | Any NXDOMAIN                                                   |
| `nxdomain_no_soa`           | NXDOMAIN without a SOA record (Quad9 style)                    |
| `nodata`                    | An empty NOERROR answer                                        |
| `refused`, `servfail`       | That response code                                             |
| `rcode:<name or number>`    | Any response code, e.g. `rcode:NOTIMP`                         |
| `ede:<code>`                | An Extended DNS Error code, e.g. `ede:17`                      |
| `default`                   | `ede:15`, `ede:16`, `ede:17`, `null_ip`, `nxdomain_no_soa`, `refused` |
| `none`                      | Never block (must be the only entry)                           |

Join signals with `+` to require all of them, e.g. `nxdomain+ede:17`.
`nxdomain`, `nodata` and `servfail` alone also match normal names.

Suggested values:

| Provider                     | `block_signals`                                          |
|------------------------------|----------------------------------------------------------|
| Quad9                        | `["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]`        |
| Cloudflare 1.1.1.2 / 1.1.1.3 | `["ede:15", "ede:16", "ede:17", "null_ip", "refused"]`     |
| AdGuard DNS                  | `["ede:15", "ede:16", "ede:17", "null_ip"]`                |
| NextDNS                      | `["ede:15", "ede:16", "ede:17", "null_ip"]`                |
| Control D                    | Match your chosen block response, e.g. `["null_ip"]`     |

> [!TIP]
> `dnsieve --speed <blocked-domain>` shows which signal each upstream matched.

### Several Servers for One Provider (`servers`, `strategy`)

Most providers offer the same filtering on several servers, such as a DoH
and a DoT address. List them together in one upstream instead of as
separate upstreams:

```toml
[[upstream]]
name = "Cloudflare"
strategy = "fastest"
block_signals = ["ede:15", "ede:16", "ede:17", "null_ip", "refused"]
servers = [
  { address = "https://security.cloudflare-dns.com/dns-query", protocol = "doh" },
  { address = "security.cloudflare-dns.com:853", protocol = "dot" },
]
```

The upstream is still **one vote** in the block consensus: a block from any
upstream wins, and an allowed answer waits for every upstream, up to
[`timeout_ms`](#timeout-timeout_ms). The first usable
answer from any of its servers is the provider's answer. `strategy` sets
which servers a lookup asks. The default, `fastest`, asks all of them at
once; to send fewer queries, see
[Reducing upstream queries](#reducing-upstream-queries).

> [!IMPORTANT]
> Only list servers with the **same filtering** in one upstream. DNSieve
> takes the first answer it gets, so if one server blocks a name and
> another does not, the block can be missed. Two block lists of one provider
> (for example Quad9 with and without its malware filter) must be two
> upstreams.

| `strategy` | Queries per lookup | Picks |
|---|---|---|
| `fastest` (default) | 1 per healthy server | Every healthy server at once; the first usable answer wins. Lowest latency, highest query cost. |
| `adaptive` | About 1 | The healthy server that has been answering fastest. Close to the latency of `fastest` for far fewer queries. |
| `failover` | 1 | The first healthy server in the listed order. The next takes over when it fails. |
| `round_robin` | 1 | The healthy servers in turn, spreading the load. |
| `random` | 1 | A healthy server picked at random. |

Each server sets `address`, `protocol` and optionally `tls`, which overrides
the upstream's `tls` key by key (and that overrides
`[upstream_settings.tls]`). `name`, `block_signals` and `strategy` are set
on the upstream, for all its servers. An upstream takes either `servers` or
`address` and `protocol`, not both; up to 16 servers.

Only healthy servers are asked: a server that keeps failing is skipped for
a while, up to 5 minutes. When a server fails or is slow, the next one is
asked within the same `timeout_ms`, so a lookup can cost an extra query now
and then. If every server is down, they are tried anyway.

The query log names the server that answered and lists every server asked
(see [logging](logging.md)); the statistics report counts each server.

### Reducing Upstream Queries

To send fewer queries to a provider with several servers, set its `strategy`
to one that asks one server per lookup:

| To get | Use |
|---|---|
| The lowest latency for about one query per lookup | `adaptive` |
| A fixed order of preference | `failover` |
| The load spread across the servers | `round_robin` or `random` |

`fastest` sends a query to every server for each lookup. A slow or failed
server costs an extra query with any strategy. Cached answers cost none, so
raising `cache.min_ttl` also reduces queries.

### Additional Providers

```toml
# Control D (malware blocking)
[[upstream]]
address = "https://freedns.controld.com/p2"
protocol = "doh"

# AdGuard DNS (ads and trackers)
[[upstream]]
address = "https://dns.adguard-dns.com/dns-query"
protocol = "doh"
block_signals = ["ede:15", "ede:16", "ede:17", "null_ip"]

# DoT example
[[upstream]]
address = "dns.quad9.net:853"
protocol = "dot"

# Plain DNS (unencrypted -- not recommended)
[[upstream]]
address = "9.9.9.9:53"
protocol = "udp"
```

## Upstream Settings

```toml
[upstream_settings]
timeout_ms = 2000            # How long to wait for upstreams on a cache miss
bootstrap_dns = "9.9.9.9:53,149.112.112.112:53"  # Bootstrap DNS for DoH/DoT hostname resolution
max_idle_conns = 128         # Connections kept per upstream (DoT/DoH)
max_concurrent_lookups = 4096  # Upstream lookups in flight at once (0 = no limit)
max_lookups_per_client = 1024  # Fair share per client once 75% busy (0 = off)
lookup_quota_exempt = []       # Forwarders the share does not apply to
```

### Connection pooling (`max_idle_conns`)

DNSieve reuses TLS connections to DoT and DoH upstreams instead of handshaking
per lookup, and pipelines DoT queries (RFC 7766): each connection carries up to
32 lookups at once, with replies matched by ID in whatever order they arrive.
`max_idle_conns` caps how many connections are kept per upstream, so one
upstream serves up to 32 x `max_idle_conns` simultaneous lookups before
connections are shared beyond 32. A burst of 64 lookups opens two connections,
not 64.

| Deployment | Value |
|---|---|
| A handful of devices | `32` |
| Household or small office, up to ~100 clients | `128` (default) |
| Hundreds of clients | `256`+ |

It is a ceiling, not a reservation: idle connections are dropped after 30
seconds, so the pool drains to nothing when traffic stops. Raise the process
file-descriptor limit alongside values of 256 or more.

Mainly affects DoT. DoH upstreams that speak HTTP/2 multiplex every concurrent
query onto one connection, so the cap only applies there on an HTTP/1.1
fallback. Plain UDP upstreams do not pool.

### Lookup limit (`max_concurrent_lookups`)

The most upstream lookups DNSieve runs at once. Clients asking for a name that
is already being looked up [share that lookup](caching.md#sharing-identical-upstream-lookups)
and do not count, so the limit only matters when many *different* uncached
names arrive together: a flood of random names from malware, a scan, or an
attack.

When the limit is reached, a new cache miss gets a
[stale answer](caching.md#serve-stale-rfc-8767) if there is one, otherwise
SERVFAIL. Cached and blocked answers are not affected. DNSieve logs a warning
at most every 10 seconds while lookups are being turned away.

The default of 4096 is sized for a large deployment (a server farm or an
enterprise resolver tier) and is far above what a household or office needs.
The [statistics report](logging.md#statistics-report) shows the peak number of
lookups in flight; set `0` to remove the limit.

### Per-client share (`max_lookups_per_client`, `lookup_quota_exempt`)

Without a share, one client sending unique names under a slow zone could take
every lookup slot, and every other client would get SERVFAIL. Once 75% of
`max_concurrent_lookups` are in flight, a client already holding
`max_lookups_per_client` lookups is turned away instead, so a single client
never holds more than 75% of the slots and the rest stay free for others.
Below 75% busy the share does not apply, so ordinary traffic never meets it.

| Option | Description |
|--------|-------------|
| `max_lookups_per_client` | Lookups one client address may hold once the server is 75% busy (capped at that 75%). `0` = no share. Default: 1024. |
| `lookup_quota_exempt` | Addresses or CIDR prefixes the share does not apply to: downstream forwarders (an office or Active Directory DNS server, a NAT gateway) that carry many users on one address. Default: empty. |

Lookups that join one already in flight, and background refreshes, never
count against a client's share.

Behind a reverse proxy, DoH clients are told apart by the address the proxy
passes on (see "DoH Behind a Reverse Proxy"), so each has its own share. A
proxy that passes no address makes all its clients share one: add it to
`lookup_quota_exempt` then.

### Timeout (`timeout_ms`)

On a cache miss every upstream is queried at once, and `timeout_ms` is how
long DNSieve waits for them:

- **A block** from any upstream is returned, and cached, as soon as it
  arrives. Block-wins needs no other answer.
- **An allowed answer** waits for every upstream, up to `timeout_ms`, so a
  fast upstream that allows a domain cannot win over a slower one that
  blocks it.
- **An upstream that misses the timeout** is given up on for that query,
  whether it is slow or not answering at all (DoH, DoT and UDP alike). The
  client gets the best answer received, or SERVFAIL if none arrived. A block
  the late upstream would have sent is missed, so that answer is not cached
  and its TTL is at most `cache.stale_ttl`.

> [!IMPORTANT]
> Set `timeout_ms` above the slowest response time of your blocking
> upstreams, including a fresh TLS handshake after an idle period. Too low,
> and slow blocks are missed; too high, and an upstream that stops answering
> delays every cache miss by the full timeout. The default of 2000 ms suits
> public resolvers.

### Bootstrap DNS

When using DoH or DoT upstreams, DNSieve needs to resolve the upstream
server's hostname. `bootstrap_dns` takes a comma-separated list of IP:port
addresses queried in parallel; the fastest response wins. The default config
uses both Quad9 anycast IPs. Set it to an empty string to use the system
resolver instead.

```toml
[upstream_settings]
bootstrap_dns = "9.9.9.9:53,149.112.112.112:53"
```

### Bootstrap IP Family

The bootstrap lookup races an A query and a AAAA query concurrently
(RFC 6555 Happy Eyeballs) and uses the first response. On hosts where one
address family is unreachable this can cause connection failures if the
wrong address type wins the race. `bootstrap_ip_family` locks the lookup to
one family:

| Value | Behaviour |
|-------|-----------|
| `"auto"` | Race A and AAAA; fastest response wins. Default when the key is omitted. |
| `"ipv4"` | Query only A records. Set in the generated default config. |
| `"ipv6"` | Query only AAAA records. Use on IPv6-only hosts. |

```toml
[upstream_settings]
bootstrap_ip_family = "ipv4"   # IPv4-only host
```

> [!NOTE]
> This setting affects only the bootstrap hostname lookup. The generated
> default config sets `"ipv4"` (works everywhere); on dual-stack hosts you
> can switch to `"auto"`.

### Upstream Re-resolution (`upstream_ttl`)

By default DNSieve resolves each upstream hostname **once at startup** and
reuses that IP for the lifetime of the process. This is fine for providers
whose IPs rarely or never change.

For environments where upstream IPs may change (custom internal resolvers,
split-horizon DNS, etc.) `upstream_ttl` controls when and how the
hostname is re-resolved.

| Value | Behaviour |
|-------|-----------|
| `-1` | **Disabled (default).** Resolve once at startup. Matches most DNS proxies. |
| `0` | **TTL-based.** Reuse the IP for the full TTL of the DNS record (30-second floor), then re-resolve on the next new connection. |
| `1-2147483647` | **Fixed interval (seconds).** Reuse the IP for this many seconds, then re-resolve on the next new connection. |

In modes 0 and N>0 a background refresh starts when `cache.renew_percent`
(default 10%) of the TTL/interval remains, so the new address is usually
ready before the old one expires. `renew_percent = 0` disables this.

In all modes:
- Re-resolution reuses `bootstrap_dns` and `bootstrap_ip_family`.
- Existing connections are never closed forcibly; the new IP applies to new
  connections only.
- If the bootstrap DNS is unreachable, the current address stays in use and
  a retry is scheduled after 30 seconds.
- Upstreams configured with a numeric IP are unaffected.

```toml
[upstream_settings]
upstream_ttl = -1   # default: disabled (one-time startup resolution)
# upstream_ttl = 0  # TTL-based re-resolution
# upstream_ttl = 300  # re-resolve every 5 minutes
```

## TLS Profiles

A profile sets which TLS versions, key exchanges and cipher suites are
allowed on every encrypted connection: DoH and DoT upstreams, the whitelist
resolver, and the DoT and DoH listeners.

| Profile | TLS versions | Key exchange | TLS 1.2 cipher suites |
|---|---|---|---|
| `pqc` | 1.3 | Post-quantum hybrids only | n/a |
| `modern` (upstream default) | 1.3 | Post-quantum preferred, classical fallback | n/a |
| `legacy` (listener default) | 1.2, 1.3 | Same as `modern` | ECDHE with AES-GCM or ChaCha20 |
| `all` | 1.0 to 1.3 | Every group Go supports | Every suite Go supports, weak ones included |

| Table | Applies to |
|---|---|
| `[upstream_settings.tls]` | DoH and DoT upstreams, and the whitelist resolver |
| `tls = { ... }` in an `[[upstream]]` | That upstream |
| `[whitelist.tls]` | The whitelist resolver |
| `[downstream.tls]` | The DoT and DoH listeners |
| `[downstream.dot.tls]`, `[downstream.doh.tls]` | That listener |

A more specific table overrides the general one key by key: keys it leaves
out come from the general table. Upstream tables also take
`verify_certificates` and `cert_sha256` ([Certificate Checks](#certificate-checks)).

```toml
[upstream_settings.tls]
profile = "modern"

[[upstream]]
address = "https://security.cloudflare-dns.com/dns-query"
protocol = "doh"
tls = { profile = "pqc" }

[downstream.tls]
profile = "legacy"

[downstream.doh.tls]
profile = "modern"   # TLS 1.3 clients only
```

Optional keys replace that part of the profile:

| Key | Values |
|---|---|
| `min_version`, `max_version` | `"1.0"`, `"1.1"`, `"1.2"`, `"1.3"` |
| `key_exchange` | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `P-256`, `P-384`, `P-521` |
| `cipher_suites` | TLS 1.0-1.2 suite names, e.g. `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`. TLS 1.3 suites are always on |

Weak options (TLS 1.0 and 1.1, CBC, RSA key exchange, 3DES, RC4) need
`profile = "all"`, and DNSieve logs `Insecure TLS profile: <where>` at startup.
Each connection that then uses one is logged as a warning:

```
WARN  | 2026/12/07 12:23:09 [dnsieve] Upstream dns.example:853 uses weak TLS: v1.0, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
WARN  | 2026/12/07 12:23:09 [dnsieve] DoT client uses weak TLS: v1.2, X25519, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (no FS or AEAD)
```

Things to know:

- `pqc` fails against servers without post-quantum key exchange. Quad9,
  Cloudflare, Google, AdGuard and NextDNS have it.
- Listeners default to `legacy`, since many clients still lack TLS 1.3.
  Upstreams default to `modern`: a server that only speaks TLS 1.2 needs
  `legacy`.
- If a middlebox breaks the larger post-quantum handshake, set
  `key_exchange = ["X25519", "P-256", "P-384"]`, and remove
  `tls = { profile = "pqc" }` from the upstreams of the generated config.
- `dnsieve --speed` shows what each upstream negotiated. Debug logging shows
  every handshake.
- With TLS 1.2 on, a listener needs a cipher suite that suits its
  certificate's key (ECDHE_ECDSA or ECDHE_RSA), and the DoH listener also
  needs an ECDHE AES-128-GCM suite for HTTP/2.

## Listener Certificate

A single TLS certificate is shared by both DoT and DoH downstream listeners.

```toml
[downstream.tls]
cert_file = "/etc/dnsieve/cert.pem"
key_file = "/etc/dnsieve/key.pem"

# Alternatively, embed base64-encoded PEM content:
# cert_base64 = "LS0tLS1CRUdJTi..."
# key_base64 = "LS0tLS1CRUdJTi..."
```

File paths take precedence over base64 content.

Required when DoT or DoH (without `use_plaintext_http`) is enabled.

## Downstream Listeners

Each listener accepts a `listen_addresses` array so you can bind to multiple
interfaces or IP families at once. All addresses share the same port.
DNSieve fails to start if any configured address cannot be bound.

```toml
[downstream.plain]
enabled = true
listen_addresses = ["0.0.0.0", "::"]   # Default: bind both IPv4 and IPv6
port = 5353  # Change to 53 for standard DNS (requires root/admin)

[downstream.dot]
enabled = false
listen_addresses = ["0.0.0.0", "::"]
port = 8853  # Change to 853 for standard DoT (requires root/admin)

[downstream.doh]
enabled = false
listen_addresses = ["0.0.0.0", "::"]
port = 4433  # Change to 443 for standard DoH (requires root/admin)
use_plaintext_http = false  # Set true for reverse proxy (no TLS cert needed)
cors_allow_origins = []     # Web origins allowed to read answers (CORS); empty = none

[downstream.doh.forwarded]
enabled = true                           # Client address from a trusted proxy's header
header = "X-Forwarded-For"               # or "Forwarded" (RFC 7239), "X-Real-IP"
trusted_proxies = ["127.0.0.0/8", "::1/128"]

[downstream.limits]
max_connections = 65536        # Client connections held open, all clients (0 = no limit)
max_connections_per_ip = 4096  # Client connections held open, one address (0 = no limit)

[downstream.rate_limit]
queries_per_second = 5000      # Per client, UDP and TCP/DoT/DoH apart (0 = no limit)
burst = 10000                  # Short bursts above the rate (0 = queries_per_second)
ipv4_prefix = 32               # Addresses limited together as one client
ipv6_prefix = 64
udp_truncate_every = 2         # Over the limit: every Nth UDP query gets TC=1, the rest dropped
exempt = ["127.0.0.0/8", "::1/128"]
```

### Connection Limits (`[downstream.limits]`)

Each TCP, DoT or DoH connection costs a file descriptor and memory for as long
as it stays open (up to `tcp_keepalive.client_timeout_sec` when idle). Without
a cap, one client could open connections until the process runs out of file
descriptors. A connection over a limit is closed as soon as it is accepted.

| Option | Description |
|--------|-------------|
| `max_connections` | Client connections held open across all stream listeners. Lowered automatically to 75% of the process file-descriptor limit when that is smaller (logged at startup); raise the limit (systemd `LimitNOFILE`, `ulimit -n`) to use more. `0` = no limit. Default: 65536. |
| `max_connections_per_ip` | Client connections held open from one address. Keep it generous: a NAT gateway or a forwarder carries many users on one address. `0` = no limit. Default: 4096. |

The defaults are sized for a large deployment. Closed connections are counted
and logged at most every 10 seconds.

### Rate Limit (`[downstream.rate_limit]`)

A token bucket per client caps the queries per second it may send. A client
is an address cut to `ipv4_prefix` or `ipv6_prefix` bits, so `/24` and `/56`
treat a whole subnet as one client. The check runs right after access
control and before the cache, and costs about 35 to 50 ns per query.

| Option | Description |
|--------|-------------|
| `queries_per_second` | Sustained queries per second one client may send. `0` = no limit. Default: 5000. |
| `burst` | Queries above the rate a client may send at once (browser start-up, cache warm-up). `0` = `queries_per_second`. Default: 10000. |
| `ipv4_prefix`, `ipv6_prefix` | Prefix lengths of the addresses limited together: 1-32 and 1-128. Defaults: 32 (one address) and 64 (one host or subnet). |
| `udp_truncate_every` | Of the UDP queries over the limit, every Nth gets an empty truncated (TC=1) reply and the rest are dropped. `0` drops them all, `1` truncates every one. Default: 2. |
| `exempt` | Addresses or CIDR prefixes never limited. Default: loopback. |

UDP and the connection-based transports (TCP, DoT and DoH) are counted
apart. A UDP source address can be forged: an attacker who floods DNSieve in
a victim's name drives the victim's UDP bucket over the limit. The truncated
replies tell the victim's resolver to retry over TCP, which cannot be
forged and has a bucket of its own, so the victim keeps getting answers
while the flood is dropped. A truncated reply is no larger than the query,
so it reflects nothing. TCP, DoT and DoH queries over the limit get
REFUSED.

The defaults are sized for a large deployment: an ordinary host sends a few
queries per second, a busy NAT gateway or forwarder a few thousand. Raise the
limit, or add the address to `exempt`, for a downstream resolver that
forwards a large network through DNSieve. The limiter tracks at most about
a million clients (about 120 MB); past that, new clients share one client's quota per
transport, so a flood from forged addresses cannot grow memory without bound.
Idle clients are forgotten. Limited queries are counted and logged at most
every 10 seconds.

### DoH CORS (`cors_allow_origins`)

By default the DoH listener sends no CORS headers, so a script on a web page a
client visits cannot read answers from it (internal names, or the remaining
TTLs that reveal what other users looked up). List the origins of web apps
that should query DNSieve from a browser, as `scheme://host[:port]`:

```toml
cors_allow_origins = ["https://dns-dashboard.example.com"]
```

`"*"` allows every origin and draws a startup warning.
`Access-Control-Allow-Private-Network` is never sent.

### IPv4 and IPv6 Listening

`listen_addresses` accepts any mix of IPv4 and IPv6 addresses; the default
`["0.0.0.0", "::"]` binds all interfaces in both families. An empty array on
an enabled listener is a startup error.

```toml
listen_addresses = ["0.0.0.0", "::"]                          # all interfaces, both families
listen_addresses = ["127.0.0.1", "::1"]                       # loopback only
listen_addresses = ["192.168.1.10", "fd12:3456:789a:1::5"]    # specific interfaces
listen_addresses = ["0.0.0.0"]                                # IPv4 only
```

DNSieve binds each address with an explicit single-family socket type, so
configuring both `0.0.0.0` and `::` does not cause the dual-stack
"address already in use" conflict seen on Linux and Windows.

### DoH Behind a Reverse Proxy

If you run DNSieve behind a reverse proxy like nginx that handles TLS
termination, set `use_plaintext_http = true`. No TLS certificate is needed
in this mode. A warning is logged at startup as a reminder.

The connection then comes from the proxy, and the client's address arrives
in a header the proxy sets. `[downstream.doh.forwarded]` reads it:

```toml
[downstream.doh.forwarded]
enabled = true
header = "X-Forwarded-For"   # or "Forwarded" (RFC 7239), "X-Real-IP"
trusted_proxies = ["127.0.0.0/8", "::1/128"]
```

| Option | Description |
|--------|-------------|
| `enabled` | Take the client address from the header of a trusted proxy's requests. Default: `true`. |
| `header` | `"X-Forwarded-For"` (default), `"Forwarded"` (RFC 7239) or `"X-Real-IP"`, in any case. |
| `trusted_proxies` | Addresses or CIDR prefixes of your proxies. Default: loopback, a proxy on the same host. |

- The header is believed only on a request whose connection comes from a
  trusted proxy. From any other address it is ignored (and counted in a
  warning), so a client that connects directly cannot claim to be someone
  else.
- The addresses are read right to left, the one the proxy added first. Each
  trusted proxy is skipped, and the first other address is the client. A
  client can write any address it likes into the header, but only to the
  left of what the proxy appends, so it cannot pass for another client.
  When every address is a trusted proxy, the leftmost is the client.
- A malformed address, `unknown`, an obfuscated identifier (RFC 7239
  section 6.3) or a `Forwarded` element without `for=` met before the client
  leaves the client unknown, and the request is refused with HTTP 403
  rather than served as the proxy. Configure the proxy so the address it
  adds is always readable.
- The client address is what `[access_control]` checks (HTTP 403 when
  refused), and what the rate limit, the per-client lookup share and the
  logs use.
- On the DoH listener, connections from trusted proxies are exempt from
  `downstream.limits.max_connections_per_ip`, since every client of the
  proxy arrives on them.
- Configure the proxy to append the connecting address (nginx:
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, or
  `X-Real-IP $remote_addr`). List only your proxies: trusting a range that
  ordinary clients connect from lets them pick their own address, and
  trusting everything is warned about at startup.
- A proxy on another host goes in `trusted_proxies` and in
  `[access_control]`.

The plain and DoT listeners take the address of the connection; they have
no header to read.

## TCP Keepalive (RFC 7828)

Controls the idle timeout of client TCP, DoT and DoH connections.

```toml
[tcp_keepalive]
client_timeout_sec = 120    # Idle timeout of client TCP/DoT/DoH connections (seconds)
```

[Details](protocol.md#tcp-keepalive-rfc-7828).

## Access Control (`[access_control]`)

```toml
[access_control]
allow = [
  "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
  "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
]
```

The client addresses DNSieve answers. A UDP query from any other address is
dropped without a reply (nothing to reflect toward a spoofed source), and a
TCP, DoT or DoH connection from one is closed when accepted. The default covers
loopback, the private ranges (RFC 1918, IPv6 ULA) and link-local, so DNSieve is
not an open resolver even on a host with a public address.

A firewall stays the first line of defense, but it is easy to bypass by
accident: Docker published ports skip host firewall rules (ufw, firewalld), and
IPv6 rules are often missing when IPv4 is locked down.

- Entries are addresses or CIDR prefixes; IPv4-mapped IPv6 clients are
  matched as IPv4.
- Add other networks your clients use, for example `"100.64.0.0/10"` for
  Tailscale or CGNAT, or a public office range.
- `["0.0.0.0/0", "::/0"]` serves everyone (an open resolver; a startup warning
  says so). An empty list is a startup error.
- Behind a reverse proxy, DoH requests are checked on the client address
  the proxy passes on (see "DoH Behind a Reverse Proxy"); a refused client
  gets HTTP 403. The proxy's own address must be allowed too.
- Refused clients are counted and logged at most every 10 seconds, with the
  last refused address, so a client missing from the list is easy to spot.
- Large lists are fine. At startup the list is compiled into sorted,
  merged address ranges (as nftables does for interval sets), so a lookup
  takes about the same time for 10 entries as for 100,000. Overlapping,
  nested and adjacent entries cost nothing.
- `["0.0.0.0/1", "128.0.0.0/1"]` and similar lists that add up to a whole
  address family count as serving everyone and get the same warning.

## Blocking Mode

When an upstream DNS server signals that a domain is blocked (malware,
phishing, tracking, etc.), DNSieve constructs its own response to the
client. The `blocking.mode` setting controls the format of that response.

```toml
[blocking]
mode = "null"          # "null", "nxdomain", "nodata", or "refused"
ipv4 = "0.0.0.0"       # null mode A answer, e.g. a block page
ipv6 = "::"            # null mode AAAA answer
ede_code = 0           # 0 = no EDE (default), 15, 16 or 17
ede_text = "Blocked ({source})"
block_all_types = true      # a block of one record type blocks the whole name
wait_for_same_name = false  # other types wait for a lookup in flight
```

| Key        | Default                | Values |
|------------|------------------------|--------|
| `ipv4`     | `"0.0.0.0"`            | An IPv4 address. Only `"null"` mode uses it |
| `ipv6`     | `"::"`                 | An IPv6 address. Only `"null"` mode uses it |
| `ede_code` | `0`                    | Extended DNS Error (RFC 8914) sent with every blocked reply: `15` Blocked, `16` Censored, `17` Filtered, or `0` for none |
| `ede_text` | `"Blocked ({source})"` | EDE extra text, at most 128 bytes. `{source}` is the upstream's [`name`](#upstream-name-name) (or else its address) or `local-blacklist`. `""` sends the code alone |

EDE is off by default: most clients ignore it, and it adds bytes to every
blocked reply. Turn it on to let clients, or you with `dig`, see why a name
is blocked. Clients that send no EDNS never get EDE: RFC 6891 allows no OPT
record in the reply.

### Modes

| Mode        | Rcode    | Answer                    | Notes                                              |
|-------------|----------|---------------------------|----------------------------------------------------|
| `"null"`    | NOERROR  | 0.0.0.0 (A) or :: (AAAA)  | **Default, recommended.** Immediate "connection refused"; other query types get NODATA. |
| `"nxdomain"`| NXDOMAIN | Empty                     | Some clients retry NXDOMAIN more aggressively.     |
| `"nodata"`  | NOERROR  | Empty                     | Domain exists, no records of the requested type.   |
| `"refused"` | REFUSED  | Empty                     | See warning below.                                 |

NXDOMAIN and NODATA answers, including `"null"` for types other than A and
AAAA, carry a synthesized SOA, so clients cache them (RFC 2308). Record TTLs
and the SOA MINIMUM are `cache.client_blocked_ttl`.

`"null"` is the default recommended by both Pi-hole and Technitium: clients
fail fast with no timeouts or retry storms. Use `"nxdomain"` or `"nodata"`
only if specific client software handles them better.

> [!WARNING]
> With `"refused"`, some clients fall back to another DNS resolver,
> bypassing the proxy entirely.

### A Block Applies to the Whole Name

Filtering providers block names, not record types: a blocked name is blocked
for A, AAAA, HTTPS and every other type. Two settings use this to save
upstream queries.

| Key                  | Default | Effect |
|----------------------|---------|--------|
| `block_all_types`    | `true`  | Once the upstreams block a lookup of A, AAAA or HTTPS for a name, its other types are answered as blocked from the cache for `cache.blocked_ttl`, without asking the upstreams. Needs the cache. |
| `wait_for_same_name` | `false` | A lookup waits for one of another record type of the same name already in flight, and is blocked with it instead of asking the upstreams. |

**How `block_all_types` works.** The block is stored once per name, class
and CD bit, next to the per-type entries (it takes one cache slot). Like
every cache entry it is kept apart by the CD bit: a block made by CD=1
lookups answers only CD=1 lookups, and a CD=0 block only CD=0 ones. A query of
another type gets the blocked reply of its own type: `0.0.0.0` for A, `::`
for AAAA, NODATA for the rest in `"null"` mode, with the EDE text naming the
upstream that blocked. Only a block of A, AAAA or HTTPS counts: those are
the types filters block a name on, while a lookup of, say, AXFR or ANY can be
refused for reasons that have nothing to do with filtering, so its block
stays its own. The types that made the block keep their own entries, so a
background refresh of one (`cache.renew_percent`) renews the block of the
name, or lifts it when every upstream answers that type without a block. An
answer for any other type does not lift it: the block covers the whole name.
A whitelist reload that whitelists the name removes it, like the name's
other entries. It is never served stale.

**When to use `wait_for_same_name`.** Browsers ask A, AAAA and HTTPS at the
same moment, so with `block_all_types` alone a blocked name still costs
three lookups the first time. With `wait_for_same_name`, AAAA and HTTPS wait
for the A lookup in flight and take its block: one lookup instead of three.
The cost is latency for names that are not blocked: the waiting types are
looked up only after the first, which adds that lookup's time to them. Turn
it on to send fewer upstream queries; leave it off when latency matters
more. A lookup of the same type does not wait; it joins the lookup in flight
when it is the same query (see shared lookups). A lookup waits only for one
with the same CD bit, and only a lookup of A, AAAA or HTTPS passes its block
on. Background refreshes never wait.

Neither setting weakens block-wins: a name is answered as blocked only
because an upstream blocked it, and an allowed answer still needs every
upstream.

For the exact wire format of each mode see
[protocol.md -- Blocked Response Format](protocol.md#blocked-response-format).

## Whitelist

The whitelist allows specific domains to bypass all blocking upstreams and be
resolved through a dedicated non-blocking resolver (Cloudflare 1.1.1.1 by
default). Whitelisted domains are never blocked, even if every blocking
upstream signals them as malicious.

The whitelist is **disabled by default**.

```toml
[whitelist]
enabled = false
list_files = ["/etc/dnsieve/whitelist.txt", "/etc/dnsieve/lists/wl-*.txt"]
list_ttl = 300
resolver_address = "https://1.1.1.1/dns-query"
resolver_protocol = "doh"
```

### List Files

Domain lists are loaded from the files in `list_files`. Each entry is a
file path or glob pattern (`*` matches any characters):

```toml
list_files = [
  "/etc/dnsieve/whitelist.txt",          # single file
  "/etc/dnsieve/lists/whitelist-*.txt",  # glob
]
```

> [!NOTE]
> On Windows, use forward slashes (`"C:/dnsieve/lists/blocklist.txt"`) or
> doubled backslashes (`"C:\\dnsieve\\..."`) in TOML strings.

**File format:** DNSieve accepts the following formats in a list file. Empty
lines and lines starting with `#` or `!` are treated as comments and are
silently skipped. Lines starting with `[` (Adblock format headers such as
`[Adblock Plus]`) are also silently skipped.

The following formats are accepted in **both** blocklists and allowlists:

| Format | Example line | Behaviour |
|--------|-------------|----------|
| **Plain domain** | `example.com` | Exact match only -- subdomains are NOT matched |
| **Wildcard domain** | `*.example.com` | Matches `example.com` AND all subdomains |
| **Hosts-file** | `0.0.0.0 example.com` | Exact match, for every name on the line; IP address prefix (`0.0.0.0`, `127.0.0.1`, `::1`, `::`) is ignored |

In addition, **AdGuard-style rules** use mode-specific prefixes:

| Rule | Valid in blocklist | Valid in allowlist | Behaviour when valid |
|------|-------------------|--------------------|----------------------|
| `\|\|example.com^` | **Yes** | Silently skipped | Matches `example.com` AND all subdomains |
| `@@\|\|example.com^` | Silently skipped | **Yes** | Matches `example.com` AND all subdomains |

Lines that are silently skipped are **not counted as invalid**. This means
you can point both `whitelist.list_files` and `blacklist.list_files` at the
same file without spurious warnings: the blocklist loads only the `||domain^`
rules and the allowlist loads only the `@@||domain^` rules.
See [Sharing a File Between Whitelist and Blacklist](#sharing-a-file-between-whitelist-and-blacklist)
for important restrictions.

Everything after `^` in an AdGuard rule is a rule modifier (e.g. `$important`,
`$third-party`). Rule modifiers are not applicable at the DNS level and are
silently ignored -- the domain is still loaded normally.

AdGuard rules with a URL path (`\|\|domain.com/path^`) are counted as invalid
because DNS filtering cannot target sub-paths.

```text
# Blocklist file: only block rules and universal formats.
# @@|| lines are silently skipped; they are not counted as invalid.
||google-analytics.com^
||tracker.example.com^
@@||safe.example.com^        # silently skipped in blocklist mode
example.com
*.internal.local
0.0.0.0 ads.tracker.net
```

```text
# Allowlist file: only exception rules and universal formats.
# || lines are silently skipped; they are not counted as invalid.
||google-analytics.com^       # silently skipped in allowlist mode
@@||safe.example.com^
@@||cdn.example.net^$important
exact-allow.example.org
*.whitelist.local
```

### Hot Reload

When `list_ttl` is a positive number of seconds, DNSieve periodically checks
all list files (mtime/size, plus re-expanding globs) and reloads them on
change:

```toml
list_ttl = 300  # check every 5 minutes; 0 = no auto-reload
```

The new set is built in private memory and swapped in atomically -- queries
always see either the old or the new complete set, never a partial load, and
are never blocked by a reload.

| Situation | What happens |
|-----------|-------------|
| No changes detected | Skip reload; debug log only |
| File modified, added (via glob), or deleted | Reload triggered; deleted files are simply excluded |
| Unrecognised line in a file | Line skipped; warning with the count after each load; debug level logs each line |
| File fails to read (permissions, I/O) | Reload aborted; previous list kept; warning logged |

> [!CAUTION]
> There is no guard against a list too large for available memory. Keep
> lists reasonable -- a warning is logged above 100,000 domains and large
> lists are not officially supported.

### Domain Matching

A plain entry matches that name only; `*.example.com`, `||example.com^` and
`@@||example.com^` match the name and every name under it (see
[List Files](#list-files)).

> [!NOTE]
> A wildcard base must contain at least one dot: TLD-wide entries like
> `*.fr` are silently dropped, and a bare `*` matches only a query
> literally named `*` -- neither can be used to match everything.

**Hierarchical deduplication** is applied automatically after loading all
files. A broader wildcard supersedes any narrower entry at any depth:

```text
# All of these reduce to just *.example.com:
*.example.com
example.com              # covered: *.example.com matches apex
test.example.com         # covered: subdomain of example.com
*.sub.example.com        # covered: narrower wildcard
deep.sub.example.com     # covered: deep subdomain
```

This deduplication happens regardless of the order entries appear in the
file or across multiple files. The final domain count and dedup count are
logged at startup and on each reload.

### Internationalized Domain Names (IDN)

List entries may be written in ACE/Punycode form (`xn--...`) or in native
Unicode as UTF-8 text. Unicode entries are normalised to ACE form internally
(RFC 5891 / IDNA 2008), so both representations match identically:

```text
# These two entries are equivalent:
xn--bcher-kva.example.com
bücher.example.com
```

### Custom whitelist resolver

You can use any non-blocking DNS resolver for whitelist lookups:

```toml
[whitelist]
enabled = true
resolver_address = "https://cloudflare-dns.com/dns-query"
resolver_protocol = "doh"

# Or plain DNS:
# resolver_address = "1.1.1.1:53"
# resolver_protocol = "udp"
```

The resolver uses `[upstream_settings.tls]` unless `[whitelist.tls]` sets
its own [TLS profile](#tls-profiles).

## Blacklist

The blacklist blocks specific domains locally without querying upstream
servers. Blocked domains return the same response as upstream-detected blocks
(configured via `[blocking]`). Blacklist has higher priority than the cache
and upstream resolvers, but lower priority than the whitelist.

The blacklist is **disabled by default**.

> [!NOTE]
> Large-scale DNS blocking is not the primary purpose of DNSieve. The
> blacklist is provided for cases where you need to block specific domains
> not covered by upstream filtering.

```toml
[blacklist]
enabled = false
list_files = ["/etc/dnsieve/blacklist.txt"]
list_ttl = 300
```

The `list_files` and `list_ttl` options work identically to the whitelist
(see above): same file format, domain matching, glob patterns, hot reload,
and IDN support.

### Query Processing Order

When both whitelist and blacklist are enabled, queries are processed in
this order:

1. **DDR** (Discovery of Designated Resolvers) -- handled first
2. **[Local zones](#local-zones)** -- names reserved for local use are
   answered locally; they never reach the whitelist, blacklist, cache or
   upstreams. An excluded zone takes the steps below.
3. **ANY queries** -- answered with a minimal HINFO record (see
   [Query Handling](#query-handling)), unless the name is known to be
   blocked, which the steps below answer.
4. **Whitelist check** -- if the domain is whitelisted:
   a. **Whitelist cache check** -- return the cached result immediately if
      a prior whitelist resolution is still valid (entry tagged Whitelisted).
   b. **Whitelist resolver** -- query the dedicated non-blocking upstream,
      store the result in the shared cache (tagged Whitelisted=true), return.
5. **Blacklist check** -- if matched, return a blocked response immediately.
   No cache lookup and no cache write occur for locally-blacklisted domains.
6. **General cache** -- return a cached response if available.
7. **Upstream** -- query all configured upstream servers; scrub the answer
   (`query_handling.scrub_responses`) and cache the result.

Before any of this, each query passes the listener's checks: access
control, the rate limit, and the header check (see [Query Handling](#query-handling)).

For a detailed explanation of how whitelist results are cached, how the
shared-cache design works, and how cache entries are selectively invalidated
on whitelist hot-reload (including wildcard matching semantics), see
[docs/caching.md](caching.md).

## Sharing a File Between Whitelist and Blacklist

Because `||domain^` lines are silently skipped by the allowlist and
`@@||domain^` lines by the blocklist, the same file can appear in both
`whitelist.list_files` and `blacklist.list_files` without warnings:

```text
# Shared file: AdGuard-style rules only.
||ads.example.com^       # loaded by blocklist, skipped by allowlist
@@||cdn.trusted.com^     # loaded by allowlist, skipped by blocklist
```

> [!WARNING]
> A shared file must contain **only** `||domain^` and `@@||domain^` lines.
> Plain domains, wildcards, and hosts-file lines are loaded by **both**
> lists, and since the whitelist is checked first, such entries become
> unconditionally whitelisted -- they will never be blocked. Keep
> plain/wildcard/hosts entries in dedicated blocklist or allowlist files.

## Query Handling

```toml
[query_handling]
any_queries = "minimal"   # "minimal", "minimal_udp" or "forward"
any_ttl = 3600            # TTL of the synthesized HINFO record (seconds)
scrub_responses = true    # remove records an upstream answer should not contain
```

### ANY Queries (`any_queries`, `any_ttl`)

ANY queries (RFC 8482) are rarely used for real lookups, but their large
answers make them a favorite for amplification attacks.

| Mode | Behavior |
|------|----------|
| `minimal` | (Default) Answer with one synthesized HINFO record whose CPU field is `RFC8482` and whose OS field is empty, as RFC 8482 section 4.2 describes. Nothing is sent upstream. |
| `minimal_udp` | Minimal over UDP; ANY queries over TCP, DoT and DoH, whose source cannot be forged, are sent upstream (RFC 8482 section 4.4 allows a responder to answer differently by transport). |
| `forward` | Send ANY queries upstream like any other. |

`any_ttl` is the TTL of the HINFO record, in seconds (RFC 8482 asks for one
long enough to stop repeated ANY queries). Default: 3600.

A name known to be blocked (blacklisted, or blocked by the upstreams for
another record type) still gets the blocked reply. The HINFO record is not
signed: DNSieve forwards and holds no zone keys, so a validating client
that asks ANY for a signed zone sees an unsigned answer. Use `forward` or
`minimal_udp` if a client relies on that.

### Response Scrubbing (`scrub_responses`)

Before an upstream answer is cached or sent, DNSieve removes the records it
should not contain, as resolvers such as Unbound and BIND do:

- **Answer section:** records off the query name's CNAME/DNAME chain, and
  records of a type other than the one asked (any type is kept for ANY).
- **Authority section:** SOA, NS and DS records of a zone that is not at or
  above a name on the chain; NSEC and NSEC3 records outside that zone; any
  other type.
- **Additional section:** everything but A and AAAA records of names a kept
  NS, MX, SRV, SVCB or HTTPS record points to.

DNSSEC signatures stay with the records they sign, and the proofs of the
zone stay, so validating clients still work. Block detection sees the
answer as the upstream sent it. Records removed are logged at debug level.
Default: `true`.

### Header Check

A query whose header claims more than 8 records after the question is
answered from the header alone, before the rest is read: NOTIMP for an
opcode other than QUERY (RFC 8906), otherwise FORMERR (RFC 1035 section
4.1.1, "unable to interpret the query"). A real query carries at most two,
an OPT record and a TSIG or SIG(0), so this never touches a real client,
while a crafted query claiming thousands of records costs no more than an
ordinary one. It has no setting.

## Local Zones

Some names are reserved for local use, and their RFCs tell DNS servers to
answer them locally instead of sending them on. DNSieve does, so these
names never cost an upstream query.
Public resolvers give the same answers, so clients see no difference.

```toml
[local_zones]
enabled = true              # Answer the zones below locally
exclude = []                # Zones to resolve normally instead
```

| Names | Answer | RFC |
|---|---|---|
| `localhost` and names under it | `127.0.0.1` (A), `::1` (AAAA), NODATA for other types | RFC 6761 s6.3 |
| `invalid`, `test` | NXDOMAIN | RFC 6761 s6.2, s6.4 |
| `local` (mDNS) | NXDOMAIN | RFC 6762 s22.1 |
| `onion` (Tor) | NXDOMAIN | RFC 7686 s2 |
| `home.arpa`, `service.arpa` | empty zone | RFC 8375, RFC 9665 |
| `resolver.arpa` | NODATA (DDR answers `_dns.resolver.arpa` SVCB first) | RFC 9462 s6.4 |
| Reverse lookups of private (`10/8`, `172.16/12`, `192.168/16`), loopback, link-local, "this network", broadcast, shared (`100.64/10`) and documentation IPv4 addresses, and of `::`, `::1`, `fd00::/8`, `fe80::/10` and `2001:db8::/32` | empty zone | RFC 6303, RFC 7793 |

An empty zone answers NXDOMAIN for every name below it, and clients cache
negative answers for 3 hours. The zones are the IANA Locally-Served DNS
Zones registry plus the special-use names above. Wire details:
[protocol.md](protocol.md#local-zones-rfc-6303-rfc-6761).

Names the RFCs say to resolve normally are not affected: `example`,
`example.com`, `.net` and `.org` (RFC 6761 s6.5), `alt` (RFC 9476) and
`ipv4only.arpa` (RFC 8880). Neither are unofficial suffixes such as `.lan`
or `.home`.

**When to exclude a zone.** If an upstream is a local router that answers
your LAN's names or reverse lookups, exclude those zones so the queries
reach it:

```toml
[local_zones]
exclude = ["168.192.in-addr.arpa", "home.arpa"]
```

Zone names are matched exactly, in any case, with or without the trailing
dot. Use the zone name from the table (for `192.168.0.0/16` reverse lookups,
`168.192.in-addr.arpa`); a name that is not a local zone gets a startup
warning. To resolve `test` names upstream, for a private test network, use
`exclude = ["test"]` (RFC 6761 s6.2). `enabled = false` turns local zones
off entirely.

## Discovery of Designated Resolvers (RFC 9461/9462)

DDR allows clients to discover that DNSieve supports encrypted DNS
protocols by querying `_dns.resolver.arpa.` for SVCB records.

```toml
[ddr]
enabled = false             # Enable DDR SVCB responses
hostname = ""               # Name of this server, e.g. "dns.example.com"
```

When enabled, queries for `_dns.resolver.arpa. SVCB` are answered locally
with SVCB records advertising the proxy's enabled encrypted listeners
(DoT and/or DoH) under `hostname`, along with its A and AAAA records.

- `hostname` is required: RFC 9462 s4 does not allow an answer without a
  name. `enabled = true` without it logs a warning and advertises nothing.
- `hostname` must resolve, through DNSieve, to the address clients use for
  DNSieve. A name in a [local zone](#local-zones), such as `dns.home.arpa`,
  does not.
- Clients check that the certificate in `[downstream.tls]` is trusted and
  lists that IP address (RFC 9462 s4.2). For a private address, some clients
  connect without this check (s4.3).

With no `hostname` or no encrypted listener there is nothing to advertise;
the query, like every other query under `resolver.arpa`, is answered by the
[local zones](#local-zones) with NODATA (RFC 9462 s4).

## Cache

```toml
[cache]
enabled = true
max_entries = 10000        # when full, rarely used entries are evicted
max_entry_bytes = 16384    # largest answer cached, in bytes (0 = no cap)
max_bytes = 0              # total size of cached answers (0 = max_entries x 4096)
blocked_ttl = 86400        # how long a blocked reply is cached (seconds)
min_ttl = 60               # minimum cache lifetime of an answer (seconds)
client_min_ttl = 0         # minimum record TTL sent to clients (0 = upstream TTL)
client_blocked_ttl = 86400 # TTL of a blocked reply as clients see it
negative_min_ttl = 600     # minimum negative-caching time for NXDOMAIN/NODATA
renew_percent = 10         # background refresh when this % of TTL remains (0 = off)
serve_stale = true         # RFC 8767: answer from expired data when upstreams fail
stale_max_age = 86400      # keep expired answers this long (seconds)
stale_ttl = 30             # TTL of records in a stale answer (seconds)
stale_recheck = 30         # after a failure, serve stale this long before retrying
stale_client_timeout_ms = 1800 # serve stale if upstreams have not answered by then
failure_ttl = 2            # do not repeat a failed lookup for this long (seconds)
```

| Option | Description |
|--------|-------------|
| `enabled` | Enable or disable the in-memory response cache. Default: `true`. |
| `max_entries` | Maximum number of cached entries. When full, an expired or rarely used entry is removed, so names clients keep asking for stay cached whatever their TTL (see [caching.md](caching.md#eviction-policy)). |
| `max_entry_bytes` | Largest answer cached, in wire bytes. A larger one is still sent to the client, just not kept. Ordinary answers are a few hundred bytes. `0` = no cap. Default: 16384. |
| `max_bytes` | Total size of the cached answers, in wire bytes. When it is reached, entries are evicted (expired ones first) until the cache fits, so memory stays bounded even if someone fills the cache with very large answers. A single answer is kept even if it is larger than this; `max_entry_bytes` caps one answer. `0` = automatic: `max_entries` x 4096 (40 MB at 10,000 entries). Default: 0. |
| `blocked_ttl` | How long a blocked reply is cached. `0` = not cached. Default: 86400. |
| `min_ttl` | Minimum time an answer is cached, so short CDN TTLs do not cause constant upstream queries. It applies to a TTL of 0 too. `0` = no minimum, and an answer with a TTL of 0 is not cached. Default: 60. |
| `client_min_ttl` | Minimum record TTL sent to clients. Raise it to cut client re-queries. `0` = upstream TTLs as-is. Default: 0. |
| `client_blocked_ttl` | TTL clients get for a blocked reply. Default: 86400. |
| `negative_min_ttl` | Minimum time clients cache "does not exist" answers. `0` = as the domain owner set it. Default: 600. |
| `renew_percent` | Threshold (0-99) at which a near-expiry entry triggers a background upstream re-query while the cached response is served immediately. `0` disables background refresh. Default: 10. |
| `serve_stale` | Serve-stale (RFC 8767): keep expired answers and serve them, marked with Extended DNS Error 3 (or 19 for NXDOMAIN), when the upstreams fail or are slow. `false` gives SERVFAIL instead. Default: `true`. |
| `stale_max_age` | How long an expired answer is kept for serve-stale (RFC 8767 maximum stale timer), 1-604800 seconds. Default: 86400. |
| `stale_ttl` | TTL of every record in a stale answer, 1-3600 seconds. RFC 8767 requires more than 0 and recommends 30. Also the highest TTL of an answer that is not cached because an upstream failed or the upstreams disagree. Default: 30. |
| `stale_recheck` | After a failed lookup, how long the stale answer is served without asking the upstreams again (RFC 8767 failure recheck timer), 1-300 seconds. Also the wait before an unsuccessful background refresh is repeated, and the most `failure_ttl` grows to. Below 30 gives a warning. Default: 30. |
| `stale_client_timeout_ms` | If the upstreams have not answered within this time and an expired answer exists, the client gets the stale answer and the lookup carries on in the background (RFC 8767 client response timer). `0` = off: the client waits for the upstreams. Should be below `upstream_settings.timeout_ms`. Default: 1800, or off when `timeout_ms` is not above that. |
| `failure_ttl` | After a lookup no upstream answered, how long the same query gets SERVFAIL (or a stale answer) without asking them again (RFC 9520), 1-300 seconds. Doubles with each failure in a row, up to `stale_recheck`. Default: 2. |

For detailed behavior -- TTL adjustment on serve, eviction algorithm, background
refresh paths (including how whitelisted entries are refreshed), serve-stale,
memory sizing, and all edge cases -- see [docs/caching.md](caching.md).

## Privacy (EDNS0 Options)

DNSieve processes EDNS0 options to protect client privacy when forwarding
queries to upstream servers. The proxy rebuilds the OPT record from scratch
(RFC 6891) rather than forwarding the client's OPT record verbatim.

```toml
[privacy.ecs]
mode = "strip"              # "strip", "forward", or "substitute"
# subnet = "1.2.3.0/24"     # Required when mode = "substitute"; use your public /24

[privacy.cookies]
mode = "reoriginate"        # "strip" or "reoriginate"

[privacy.nsid]
mode = "strip"              # "strip", "forward", or "substitute"
# value = "dnsieve-01"      # Required when mode = "substitute"

[privacy.padding]
upstream_padding = true     # Add RFC 8467 block-length padding to encrypted upstream queries
```

### EDNS Client Subnet (RFC 7871)

| Mode          | Behaviour                                                 |
|---------------|-----------------------------------------------------------|
| `"strip"`     | Remove ECS from all forwarded queries (default, best for privacy) |
| `"forward"`   | Forward a client's ECS to upstreams if its subnet is publicly routable; answers are cached per subnet |
| `"substitute"`| Replace client ECS with the configured `subnet`; use a public subnet, as some upstreams refuse private ones |

### DNS Cookies (RFC 7873)

| Mode            | Behaviour                                               |
|-----------------|---------------------------------------------------------|
| `"strip"`       | Remove all cookies from forwarded queries and responses   |
| `"reoriginate"` | Maintain per-upstream cookie state; generate proxy's own client cookies (default) |

### Name Server Identifier (RFC 5001)

| Mode          | Behaviour                                                 |
|---------------|-----------------------------------------------------------|
| `"strip"`     | Remove NSID from forwarded queries (default)              |
| `"forward"`   | Forward NSID requests to upstreams verbatim               |
| `"substitute"`| Return proxy's own NSID `value` to clients                |

### Padding (RFC 7830 / RFC 8467)

| Setting                      | Behaviour                                                                             |
|------------------------------|---------------------------------------------------------------------------------------|
| `upstream_padding = false`   | No padding added to upstream queries                                                  |
| `upstream_padding = true`    | Pad queries to encrypted upstreams (default) |

Client padding is automatic; see [Padding](protocol.md#padding-rfc-7830--rfc-8467).

## Logging

```toml
[logging]
log_level_stdout = "info"    # json, debug, info, warn, error, off
log_level_file   = "info"    # same values -- controls the rotating log file
log_max_size_mb  = 10        # Max file size before rotation
log_max_backups  = 5         # Rotated files to keep
log_max_age_days = 30        # Max age of rotated files
slow_upstream_ms = 200       # Warn when upstream exceeds this (0 = disabled)
stats_interval   = 0         # Statistics report every N seconds (0 = shutdown and SIGUSR1 only)
```

- `json` logs a structured event for every query; the text levels log
  operational messages only. Formats and fields: [logging.md](logging.md).
- `slow_upstream_ms`: an upstream slower than this is logged as a warning.
- `stats_interval`: `3600` gives an hourly
  [statistics report](logging.md#statistics-report); it is always written
  at shutdown and on `SIGUSR1`.

## CLI Flags

| Flag             | Description                                      |
|------------------|--------------------------------------------------|
| `--cfgfile`      | Custom config file path                          |
| `--logdir`       | Custom log directory path                        |
| `--version`      | Show version and exit                            |
| `--install`      | Install as system service (prompts for label)    |
| `--uninstall`    | Uninstall system service (lists and prompts)     |
| `--speed`        | Test upstream speed and diagnose resolver behaviour (optional: comma-separated domains, each optionally `/TYPE+TYPE`; see the [FAQ](faq.md)) |

Both single-dash (`-cfgfile`) and double-dash (`--cfgfile`) are accepted.

## Validation

DNSieve checks the config at startup and before `--speed`. A value it
cannot use stops startup with an `ERROR |` line that names the key and what
it accepts; the allowed values are in each section above, and the common
cases in [troubleshooting](troubleshooting.md#config-validation-errors-on-startup).

**Warnings (startup proceeds, logged to stderr):**

Settings:
- An unknown setting (ignored)
- A [deprecated setting](#deprecated-settings) (ignored)

Upstreams:
- An encrypted upstream, or the whitelist resolver, with
  `verify_certificates = false` and no `cert_sha256`
- `Insecure TLS profile` where `profile = "all"` is in use
- `upstream_settings.timeout_ms` < 100 ms
- `upstream_settings.max_concurrent_lookups` between 1 and 15
- More than 3 upstream servers configured
- Any upstream uses `protocol = "udp"` (plain DNS, unencrypted)
- `upstream[N].block_signals` has a signal that also matches normal names, e.g. a bare `nxdomain`

Listeners:
- DoH listener running in plain HTTP mode (`use_plaintext_http = true`)
- `downstream.limits.max_connections_per_ip` above `max_connections`
- `downstream.doh.cors_allow_origins` contains `"*"`

Access control:
- `access_control.allow` admits every address (`0.0.0.0/0` or `::/0`)

File permissions (not on Windows):
- The config file holds `downstream.tls.key_base64` and other users can read it
- `downstream.tls.key_file` can be read by other users

Blocking:
- `blocking.mode = "refused"` (some clients may fall back to another resolver)

Logging:
- `logging.slow_upstream_ms` is negative (treated as 0, disabled)
- `logging.stats_interval` is negative (treated as 0, disabled)

Privacy:
- `privacy.ecs.mode = "forward"` (sends client IP subnet to upstreams, reduces privacy)
- `privacy.nsid.mode = "substitute"` but no `value` configured (returns empty NSID)

Whitelist / Blacklist:
- Whitelist or blacklist enabled but `list_files` is not configured
- `whitelist.list_ttl` or `blacklist.list_ttl` is negative (treated as 0, auto-reload disabled)

---

**List loading (startup and each reload):**

- A glob that matches no file is skipped with a warning. A file that cannot
  be read is skipped at startup; on a reload the previous list is kept.
- Lines that are not a valid entry are counted and reported after each load
  (see [Hot Reload](#hot-reload)); entries longer than DNS allows (a label
  over 63 or a name over 253 characters) count as invalid.
- No valid entry in any file, or more than 100,000 entries, gives a warning.

> [!NOTE]
> `whitelist.resolver_address` is not checked at startup. An unreachable
> address does not prevent startup; whitelisted queries return SERVFAIL and
> the error is logged per query.

---

## Deprecated Settings

Only relevant when upgrading. These settings are ignored; delete them from
your config file.

| Setting | Version | Reason |
|---|---|---|
| `tcp_keepalive.upstream_timeout_sec` | v1.3.0 | upstreams no longer get a keepalive timeout |
| `upstream_settings.verify_certificates` | v1.3.0 | moved to upstream_settings.tls |
| `upstream.verify_certificates` | v1.3.0 | moved to the upstream's tls |
| `tls` | v1.3.0 | moved to downstream.tls |
| `upstream_settings.min_wait_ms` | v1.4.0 | a block now ends the wait whenever it arrives; timeout_ms alone bounds it |
