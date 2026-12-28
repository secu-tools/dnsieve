# DNSieve

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](go.mod)
[![CI](https://github.com/secu-tools/dnsieve/actions/workflows/ci.yml/badge.svg)](https://github.com/secu-tools/dnsieve/actions/workflows/ci.yml)
[![Build](https://github.com/secu-tools/dnsieve/actions/workflows/build.yml/badge.svg)](https://github.com/secu-tools/dnsieve/actions/workflows/build.yml)
[![CodeQL](https://github.com/secu-tools/dnsieve/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/secu-tools/dnsieve/actions/workflows/github-code-scanning/codeql)
[![Dependency Graph](https://github.com/secu-tools/dnsieve/actions/workflows/dependabot/update-graph/badge.svg)](https://github.com/secu-tools/dnsieve/actions/workflows/dependabot/update-graph)

## Introduction

DNS filtering proxy that queries multiple upstream DNS servers concurrently
and enforces block-consensus: if **any** upstream signals a domain is
blocked, the blocked response is returned to the client.

Instead of maintaining local block lists, DNSieve fans each query out to
upstream resolvers that already perform threat-intelligence filtering --
such as Quad9, Cloudflare for Families, or Control D -- and enforces the
strictest outcome. There are no lists to download or refresh, and combining
providers gives complementary coverage. An optional local blacklist
(disabled by default) covers domains your upstreams miss.

<div align="center">

Watch the introduction video:

[<img src="docs/images/intro-video.png" alt="Watch the DNSieve introduction video on YouTube" width="560">](https://youtu.be/gevc7T5DPrU)

</div>

> [!TIP]
> Fanning out to all upstreams adds a little latency versus a single
> resolver. Use 2-3 fast upstream servers for best results.

## App Privacy

The app communicates only with the IPs and domains you configure. If
bootstrap servers are unavailable or not configured, it falls back to your
computer's default DNS servers to resolve upstream domains. No telemetry, no
callbacks -- feel free to read the code to verify.

## How It Works

1. A client sends a query over plain DNS, DoT or DoH.
2. Local answers come first: [local zones](docs/configuration.md#local-zones)
   such as `localhost` and `home.arpa`, the whitelist, the blacklist, then
   the cache.
3. On a cache miss, every upstream is asked at once. A block from **any**
   upstream wins; an allowed answer waits for every upstream, up to a timeout.
4. The answer is cached. A popular entry is refreshed in the background
   before it expires.

The full order is in
[Query Processing Order](docs/configuration.md#query-processing-order), and
the block rules in [Block Detection](docs/protocol.md#block-detection).

## Features

- Plain DNS, DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484), to
  upstreams and from clients
- Several servers per provider with failover and health tracking
  ([servers](docs/configuration.md#several-servers-for-one-provider-servers-strategy))
- Cache with background refresh, frequency-aware eviction and serve-stale
  ([caching](docs/caching.md))
- Optional whitelist and blacklist files with wildcards and hot reload
- Abuse protection: client allow list, rate limit, connection and lookup
  limits ([access control](docs/configuration.md#access-control-access_control))
- TLS profiles with post-quantum key exchange preferred
  ([TLS profiles](docs/configuration.md#tls-profiles))
- Statistics report and JSON query logs ([logging](docs/logging.md))
- Service install for Windows, Linux (systemd, OpenWRT) and macOS
- Builds for Linux, Windows, macOS and OpenWRT (amd64/arm64), IPv4 and IPv6

## Quick Start

<div align="center">

Watch the setup video:

[<img src="docs/images/setup-video.png" alt="Watch the DNSieve setup video on YouTube" width="560">](https://youtu.be/T7wVR_Us5Vs)

</div>

### Docker

```bash
mkdir -p config log
docker compose -f docker/docker-compose.yml up -d
```

A default `config.toml` is generated in `./config/` on first run. See
[docs/docker.md](docs/docker.md).

### Binary

Download a build from
[Releases](https://github.com/secu-tools/dnsieve/releases), or install with
Go:

```bash
go install github.com/secu-tools/dnsieve@latest
```

Run it. On first launch it offers to write a default config
([where](docs/files.md)):

```bash
./dnsieve
./dnsieve --cfgfile /etc/dnsieve/config.toml --logdir /var/log/dnsieve/
```

Check your upstreams from where you are:

```bash
./dnsieve --speed
```

Install it as a system service (prompts for an optional label):

```bash
sudo ./dnsieve --install
sudo ./dnsieve --uninstall
```

### Next steps

DNSieve listens on port 5353 by default and answers private networks
only. Point your clients or router at it, then see
[Configuration](docs/configuration.md#common-changes) for the usual
changes: port 53, upstreams, DoT/DoH, and blocking.

## Cloudflare Worker Version

[dnsieve-cfw](https://github.com/secu-tools/dnsieve-cfw) does the same job
as a Cloudflare Worker, with no server to run. Clients reach it over
DNS-over-HTTPS only.

<div align="center">

Watch how the two versions differ:

[<img src="docs/images/compare-video.png" alt="Watch the DNSieve and dnsieve-cfw comparison video on YouTube" width="560">](https://youtu.be/Nznuswi8Mv8)

</div>

## Documentation

Setting up and running:

- [docs/configuration.md](docs/configuration.md) -- Configuration reference
- [docs/docker.md](docs/docker.md) -- Docker deployment
- [docs/files.md](docs/files.md) -- File locations and the systemd unit
- [docs/faq.md](docs/faq.md) -- Frequently asked questions
- [docs/troubleshooting.md](docs/troubleshooting.md) -- Common problems

Technical details:

- [docs/protocol.md](docs/protocol.md) -- DNS protocol and RFC behaviour
- [docs/caching.md](docs/caching.md) -- Cache design
- [docs/logging.md](docs/logging.md) -- Log formats and the statistics report
- [docs/compilation.md](docs/compilation.md) -- Building from source
- [docs/testing.md](docs/testing.md) -- Test suites

## License

MIT License -- see [LICENSE](LICENSE).

Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)

GitHub Repository: https://github.com/secu-tools/dnsieve
