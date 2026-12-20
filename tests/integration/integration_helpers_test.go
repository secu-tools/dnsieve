// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build integration

package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/server"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// Shared test helpers; see internal/testutil.
var (
	findFreePort = testutil.FreePort
)

// startTestServer starts a DNSieve server with the given config in-process
// and returns the port it is listening on and a cancel function to stop it.
// It probes upstream reachability using three bootstrap IP-family strategies
// in order: "auto" (RFC 6555 race, exercises the default code path), "ipv4"
// (A records only, works on IPv4-only CI runners), then "ipv6" (AAAA only).
// The server is restarted with each strategy until a probe query returns
// NOERROR. If all strategies fail the test fails immediately (t.Fatal).
func startTestServer(t *testing.T, cfg *config.Config) (int, context.CancelFunc) {
	t.Helper()
	return startTestServerFamilies(t, cfg, []string{"auto", "ipv4", "ipv6"})
}

// liveConfig is the default config with the upstreams these tests query:
// Quad9 and Cloudflare Security over DoH.
func liveConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{
		{
			Address:      "https://dns.quad9.net/dns-query",
			Protocol:     "doh",
			BlockSignals: []string{"ede:15", "ede:16", "ede:17", "nxdomain_no_soa"},
		},
		{
			Address:      "https://security.cloudflare-dns.com/dns-query",
			Protocol:     "doh",
			BlockSignals: []string{"ede:15", "ede:16", "ede:17", "null_ip", "refused"},
		},
	}
	return cfg
}

// startBlockTestServer is startTestServer for tests that need the blocking
// upstream to answer. "auto" is skipped: on a host where one address family
// has no route, each dial can pick the dead family, so the probe can pass on
// one upstream while the upstream that blocks fails. The non-blocking
// upstream's clean answer is then served and the test sees no block. Pinning
// a family, as the e2e suite and the generated default config do, makes
// every upstream reachable or none.
func startBlockTestServer(t *testing.T, cfg *config.Config) (int, context.CancelFunc) {
	t.Helper()
	// The test upstream answers 0.0.0.0 itself; EDE 15 marks DNSieve's own
	// block reply, which isBlockedResponse looks for.
	cfg.Blocking.EDECode = 15
	return startTestServerFamilies(t, cfg, []string{"ipv4", "ipv6"})
}

// startTestServerFamilies starts the server with each bootstrap IP family in
// turn until an upstream probe succeeds (see startTestServer).
func startTestServerFamilies(t *testing.T, cfg *config.Config, families []string) (int, context.CancelFunc) {
	t.Helper()

	cfg.Downstream.Plain.Enabled = true
	cfg.Downstream.Plain.ListenAddresses = []string{"127.0.0.1"}
	cfg.Downstream.DoT.Enabled = false
	cfg.Downstream.DoH.Enabled = false

	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "integration")

	for _, family := range families {
		port := findFreePort(t)

		cfgCopy := *cfg
		cfgCopy.UpstreamSettings = cfg.UpstreamSettings
		cfgCopy.Downstream.Plain.Port = port
		cfgCopy.UpstreamSettings.BootstrapIPFamily = family

		resolver, err := upstream.NewResolver(&cfgCopy, logger)
		if err != nil {
			t.Logf("bootstrap_ip_family=%q: resolver error: %v", family, err)
			continue
		}

		c := cache.New(
			cfgCopy.Cache.MaxEntries,
			cfgCopy.Cache.BlockedTTL,
			cfgCopy.Cache.MinTTL,
			cfgCopy.Cache.RenewPercent,
		)

		handler := server.NewHandler(resolver, nil, nil, c, logger, &cfgCopy)

		ctx, cancel := context.WithCancel(context.Background())

		go func() {
			if serveErr := server.ServePlain(ctx, handler, &cfgCopy, logger); serveErr != nil {
				t.Logf("server stopped: %v", serveErr)
			}
		}()

		waitForServer(t, port)

		// Probe upstream reachability. ReadTimeout (7 s) must remain greater
		// than the proxy's upstream TimeoutMS (5 s) to avoid a tie-race.
		probeQ := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn("example.com"), dns.TypeA)
		probeQ.RecursionDesired = true
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		reachable := false
		for probe := 1; probe <= 3; probe++ {
			c2 := dns.NewClient()
			c2.Transport.ReadTimeout = 7 * time.Second
			ctx2, cancel2 := context.WithTimeout(context.Background(), 8*time.Second)
			resp, _, probeErr := c2.Exchange(ctx2, probeQ, "udp", addr)
			cancel2()
			if probeErr == nil && resp != nil && resp.Rcode != dns.RcodeServerFailure {
				t.Logf("upstream reachable (bootstrap_ip_family=%q, probe %d/3)", family, probe)
				reachable = true
				break
			}
			t.Logf("bootstrap_ip_family=%q probe %d/3: upstream not yet reachable", family, probe)
			if probe < 3 {
				time.Sleep(time.Duration(probe) * time.Second)
			}
		}

		if reachable {
			return port, cancel
		}

		cancel()
		t.Logf("bootstrap_ip_family=%q: upstream unreachable after 3 probes, trying next strategy", family)
	}

	t.Fatalf("upstream unreachable with all bootstrap IP family strategies %v", families)
	return 0, nil
}

// waitForServer waits until the server on port answers over TCP and UDP, for
// up to 5 seconds.
func waitForServer(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if !testutil.WaitForDNS(addr, 5*time.Second) {
		t.Logf("warning: server at %s may not be ready", addr)
	}
}

// queryLocal sends a DNS query to 127.0.0.1:<port> over UDP.
// It retries up to 3 times (with 1 s / 2 s backoff) on transport errors
// and transient SERVFAIL responses from upstreams.
func queryLocal(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	const maxAttempts = 3
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	var lastErr error
	var lastResp *dns.Msg
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		c := dns.NewClient()
		c.Transport.ReadTimeout = 15 * time.Second
		query := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(name), qtype)
		query.RecursionDesired = true
		// Advertise EDNS0 so the receive buffer is large enough for
		// responses that carry DNSSEC records (NSEC + RRSIG can exceed
		// the legacy 512-byte non-EDNS limit).
		query.UDPSize = dns.DefaultMsgSize

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		resp, _, err := c.Exchange(ctx, query, "udp", addr)
		cancel()
		if err != nil {
			lastErr = err
			t.Logf("query %s %s (attempt %d/%d): %v", name, dns.TypeToString[qtype], attempt, maxAttempts, err)
		} else if resp.Rcode == dns.RcodeServerFailure && attempt < maxAttempts {
			lastResp = resp
			t.Logf("query %s %s (attempt %d/%d): SERVFAIL, retrying", name, dns.TypeToString[qtype], attempt, maxAttempts)
		} else {
			return resp
		}
		if attempt < maxAttempts {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	if lastErr != nil {
		t.Fatalf("query %s %s: all %d attempts failed: %v", name, dns.TypeToString[qtype], maxAttempts, lastErr)
	}
	return lastResp
}
