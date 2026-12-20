// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build e2e

// Package e2e contains end-to-end tests for DNSieve.
// These tests start a real DNSieve proxy with various configurations and
// validate its behaviour by sending queries over all supported protocols.
//
// Run with: go test -tags e2e -v ./tests/e2e/ -timeout 600s
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/server"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// Shared test helpers; see internal/testutil.
var (
	findFreePort  = testutil.FreePort
	hasEDEBlocked = testutil.HasEDEBlocked
)

// knownBlockedDomain is Cloudflare's malware test name, which the default
// upstreams block (security.cloudflare-dns.com answers 0.0.0.0 and :: with
// EDE 16). Block tests fail when it is not blocked, so a passing run means
// blocking was exercised.
const knownBlockedDomain = "malware.testcategory.com"

// queryTimeout is the per-query deadline used throughout e2e tests.
const queryTimeout = 25 * time.Second

// serverPorts holds the ports assigned to each listener.
type serverPorts struct {
	plain int
	dot   int
	dohH  int // plaintext HTTP DoH
	dohS  int // HTTPS DoH
}

// startServer starts a DNSieve proxy with the given config and returns the
// ports it is listening on and a cancel function to stop the server.
// Only listeners whose port is non-zero (and protocol is enabled) are started.
func startServer(t *testing.T, cfg *config.Config) context.CancelFunc {
	t.Helper()
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "e2e")

	resolver, err := upstream.NewResolver(cfg, logger)
	if err != nil {
		t.Fatalf("create resolver: %v", err)
	}

	var wlResolver *upstream.WhitelistResolver
	if cfg.Whitelist.Enabled {
		wlBootstrapIPs := upstream.ParseBootstrapDNSAddrs(cfg.UpstreamSettings.BootstrapDNS)
		wlIPFamily := cfg.UpstreamSettings.BootstrapIPFamily
		if wlIPFamily == "" {
			wlIPFamily = "auto"
		}
		wlTLS, err := upstream.NewTLSOptions(cfg.WhitelistTLS())
		if err != nil {
			t.Fatalf("whitelist tls: %v", err)
		}
		wlResolver, err = upstream.NewWhitelistResolver(&cfg.Whitelist, edns.NewMiddleware(cfg), wlTLS, wlBootstrapIPs, wlIPFamily, cfg.UpstreamSettings.UpstreamTTL, cfg.Cache.RenewPercent, logger)
		if err != nil {
			t.Fatalf("create whitelist resolver: %v", err)
		}
	}

	c := cache.New(
		cfg.Cache.MaxEntries,
		cfg.Cache.BlockedTTL,
		cfg.Cache.MinTTL,
		cfg.Cache.RenewPercent,
	)

	handler := server.NewHandler(resolver, wlResolver, nil, c, logger, cfg)

	ctx, cancel := context.WithCancel(context.Background())

	if cfg.Downstream.Plain.Enabled {
		go func() {
			if serveErr := server.ServePlain(ctx, handler, cfg, logger); serveErr != nil {
				logger.Debugf("plain server stopped: %v", serveErr)
			}
		}()
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.Downstream.Plain.Port)
		if !testutil.WaitForDNS(addr, 5*time.Second) {
			t.Logf("warning: server at %s may not be fully ready", addr)
		}
	}

	if cfg.Downstream.DoT.Enabled {
		go func() {
			if serveErr := server.ServeDoT(ctx, handler, cfg, logger); serveErr != nil {
				logger.Debugf("dot server stopped: %v", serveErr)
			}
		}()
		waitForPort(t, "tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Downstream.DoT.Port))
	}

	if cfg.Downstream.DoH.Enabled {
		go func() {
			if serveErr := server.ServeDoH(ctx, handler, cfg, logger); serveErr != nil {
				logger.Debugf("doh server stopped: %v", serveErr)
			}
		}()
		var dohProto string
		if cfg.Downstream.DoH.UsePlaintextHTTP {
			dohProto = "tcp"
		} else {
			dohProto = "tcp"
		}
		waitForPort(t, dohProto, fmt.Sprintf("127.0.0.1:%d", cfg.Downstream.DoH.Port))
	}

	return cancel
}

// waitForPort probes the address until it accepts connections or times out.
func waitForPort(t *testing.T, network, addr string) {
	t.Helper()
	if !testutil.WaitForPort(network, addr, 5*time.Second) {
		t.Logf("warning: server at %s may not be fully ready", addr)
	}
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

// plainConfig returns a minimal plain-DNS-only config for tests.
// bootstrap_ip_family is set to "ipv4" so that tests that use startServer
// directly behave deterministically on IPv4-only CI runners: the bootstrap
// DNS will only return A records for the upstream DoH hostnames, preventing
// the non-deterministic IPv6-first behaviour of "auto" from causing spurious
// SERVFAIL responses when IPv6 connectivity is absent.
func plainConfig(port int) *config.Config {
	cfg := liveConfig()
	// The test upstream answers 0.0.0.0 itself; EDE 15 marks DNSieve's own
	// block reply, which isBlockedResponse looks for.
	cfg.Blocking.EDECode = 15
	cfg.Downstream.Plain.Enabled = true
	cfg.Downstream.Plain.ListenAddresses = []string{"127.0.0.1"}
	cfg.Downstream.Plain.Port = port
	cfg.Downstream.DoT.Enabled = false
	cfg.Downstream.DoH.Enabled = false
	cfg.UpstreamSettings.TimeoutMS = 5000
	cfg.UpstreamSettings.BootstrapIPFamily = "ipv4"
	return cfg
}

// makePlainQuery creates a DNS query message for the given name and type.
func makePlainQuery(name string, qtype uint16) *dns.Msg {
	q := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(name), qtype)
	q.RecursionDesired = true
	return q
}

// maxQueryAttempts is the number of times a query helper will retry on
// transient failures (transport errors or SERVFAIL from an upstream).
const maxQueryAttempts = 3

// startServerReachable starts a DNSieve proxy and confirms that at least one
// upstream resolver is reachable before returning. It probes using three
// bootstrap IP-family strategies in order: "auto" (RFC 6555 race, exercises
// the default config path), "ipv4" (A records only, works on IPv4-only CI
// runners), then "ipv6" (AAAA records only, for IPv6-only environments).
// The server is restarted with each strategy until a probe query returns
// NOERROR. Each strategy is probed up to probeAttemptsPerFamily times with
// backoff to tolerate transient upstream delays. If every strategy exhausts
// all probe attempts the test fails immediately (t.Fatal): exhausting all
// three families indicates a genuine total network outage on the runner.
//
// Trying "auto" first verifies that the bootstrap_ip_family="auto" code path
// works correctly on the current runner. On GitHub-hosted runners IPv6
// outbound connectivity is not available, so "auto" will non-deterministically
// receive IPv6 addresses that cannot connect; "ipv4" is then tried as the
// first fallback and succeeds on those runners.
//
// The probe ReadTimeout (7 s) must remain strictly greater than the proxy's
// upstream TimeoutMS (5000 ms) to avoid a timing race where the proxy has
// already received a successful upstream response but the probe client's
// deadline fires at the same instant.
const probeAttemptsPerFamily = 3

func startServerReachable(t *testing.T, cfg *config.Config) context.CancelFunc {
	t.Helper()
	port := cfg.Downstream.Plain.Port
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	for _, family := range []string{"auto", "ipv4", "ipv6"} {
		// Clone the upstream settings so the caller's config is not modified.
		us := cfg.UpstreamSettings
		us.BootstrapIPFamily = family
		cfgCopy := *cfg
		cfgCopy.UpstreamSettings = us

		cancel := startServer(t, &cfgCopy)

		// Probe upstream health, retrying to tolerate transient upstream delays.
		// ReadTimeout (7 s) > proxy TimeoutMS (5 s) to prevent a tie-race where
		// the proxy returns a valid response at ~5 s but the probe deadline fires
		// simultaneously.
		q := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn("example.com"), dns.TypeA)
		q.RecursionDesired = true
		reachable := false
		for probe := 1; probe <= probeAttemptsPerFamily; probe++ {
			c := dns.NewClient()
			c.Transport.ReadTimeout = 7 * time.Second
			ctx, ctxCancel := context.WithTimeout(context.Background(), 8*time.Second)
			resp, _, err := c.Exchange(ctx, q, "udp", addr)
			ctxCancel()
			if err == nil && resp != nil && resp.Rcode != dns.RcodeServerFailure {
				t.Logf("upstream reachable (bootstrap_ip_family=%q, probe %d/%d)", family, probe, probeAttemptsPerFamily)
				reachable = true
				break
			}
			t.Logf("bootstrap_ip_family=%q probe %d/%d: upstream not yet reachable", family, probe, probeAttemptsPerFamily)
			if probe < probeAttemptsPerFamily {
				time.Sleep(time.Duration(probe) * time.Second)
			}
		}

		if reachable {
			return cancel
		}

		cancel()
		// Wait for the previous server to fully release the port before starting
		// the next strategy. Without this, the next startServer call races with
		// the old server goroutine closing its listener: waitForPort may connect
		// to the still-dying server and return successfully while the new server's
		// net.Listen call fails silently (port still occupied). The new server
		// goroutine then exits, leaving nothing on the port when the test queries.
		portReleaseDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(portReleaseDeadline) {
			conn, dialErr := net.DialTimeout("tcp", addr, 50*time.Millisecond)
			if dialErr != nil {
				break // port is no longer in use by the previous server
			}
			conn.Close()
			time.Sleep(10 * time.Millisecond)
		}
		t.Logf("bootstrap_ip_family=%q: upstream unreachable after %d probes, trying next strategy", family, probeAttemptsPerFamily)
	}

	t.Fatal("upstream unreachable with all bootstrap IP family strategies (auto, ipv4, ipv6); " +
		"no network connectivity on this runner")
	return nil
}

// queryUDP sends a DNS query over UDP and returns the response.
func queryUDP(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return queryWithTransport(t, port, "udp", name, qtype)
}

// queryTCP sends a DNS query over TCP and returns the response.
func queryTCP(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return queryWithTransport(t, port, "tcp", name, qtype)
}

// queryUDPEDNS sends an EDNS query over UDP. A reply carries EDE (RFC 8914),
// and so the Blocked code isBlockedResponse looks for, only when the query
// had an OPT record (RFC 6891 s6.1.1), so block tests must use this.
func queryUDPEDNS(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	query := makePlainQuery(name, qtype)
	query.UDPSize = dns.DefaultMsgSize
	return exchangeWithRetry(t, port, "udp", query)
}

func queryWithTransport(t *testing.T, port int, transport, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return exchangeWithRetry(t, port, transport, makePlainQuery(name, qtype))
}

// exchangeWithRetry sends query, retrying transport errors and SERVFAIL.
func exchangeWithRetry(t *testing.T, port int, transport string, query *dns.Msg) *dns.Msg {
	t.Helper()
	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	c.Transport.WriteTimeout = 5 * time.Second

	q := query.Question[0].Header()
	name, qtype := q.Name, dns.RRToType(query.Question[0])
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	var lastErr error
	var lastResp *dns.Msg
	for attempt := 1; attempt <= maxQueryAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		resp, _, err := c.Exchange(ctx, query, transport, addr)
		cancel()
		if err != nil {
			lastErr = err
			t.Logf("query %s %s over %s (attempt %d/%d): %v", name, dns.TypeToString[qtype], transport, attempt, maxQueryAttempts, err)
		} else if resp.Rcode == dns.RcodeServerFailure && attempt < maxQueryAttempts {
			lastResp = resp
			t.Logf("query %s %s over %s (attempt %d/%d): SERVFAIL, retrying", name, dns.TypeToString[qtype], transport, attempt, maxQueryAttempts)
		} else {
			return resp
		}
		if attempt < maxQueryAttempts {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	if lastErr != nil {
		t.Fatalf("query %s %s over %s port %d: all %d attempts failed: %v", name, dns.TypeToString[qtype], transport, port, maxQueryAttempts, lastErr)
	}
	return lastResp
}

// queryUDPLargeBuffer sends a UDP DNS query advertising a 4096-byte buffer and
// tolerates overflow/truncation errors from the OS or DNS library. It returns
// (nil, err) when the response could not be unpacked due to truncation, which
// is acceptable for queries that may produce large ANY responses.
func queryUDPLargeBuffer(t *testing.T, port int, name string, qtype uint16) (*dns.Msg, error) {
	t.Helper()
	query := makePlainQuery(name, qtype)
	query.UDPSize = 4096

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "udp", addr)
	return resp, err
}

// queryUDPWithOPT sends a DNS query with a custom OPT record over UDP.
func queryUDPWithOPT(t *testing.T, port int, name string, qtype uint16, udpSize uint16) *dns.Msg {
	t.Helper()
	query := makePlainQuery(name, qtype)
	query.UDPSize = udpSize

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "udp", addr)
	if err != nil {
		t.Fatalf("query %s %s (UDPSize=%d): %v", name, dns.TypeToString[qtype], udpSize, err)
	}
	return resp
}

// queryWithNSID sends a DNS query with an NSID option over UDP.
func queryWithNSID(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	query := makePlainQuery(name, qtype)
	// Add NSID option to request NSID from server
	query.Pseudo = append(query.Pseudo, &dns.NSID{})

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "udp", addr)
	if err != nil {
		t.Fatalf("query %s %s with NSID: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

// queryWithECS sends a DNS query with an ECS option over UDP.
func queryWithECS(t *testing.T, port int, name string, qtype uint16, subnet string) *dns.Msg {
	t.Helper()

	query := makePlainQuery(name, qtype)

	prefix, err := parsePrefix(subnet)
	if err != nil {
		t.Fatalf("parse ECS subnet %s: %v", subnet, err)
	}
	ecs := &dns.SUBNET{
		Address: prefix.addr,
		Netmask: uint8(prefix.bits),
		Scope:   0,
	}
	if prefix.is4 {
		ecs.Family = 1
	} else {
		ecs.Family = 2
	}
	query.Pseudo = append(query.Pseudo, ecs)

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "udp", addr)
	if err != nil {
		t.Fatalf("query %s with ECS %s: %v", name, subnet, err)
	}
	return resp
}

// queryWithCookie sends a DNS query with a client cookie over UDP.
func queryWithCookie(t *testing.T, port int, name string, qtype uint16, clientCookie string) *dns.Msg {
	t.Helper()

	query := makePlainQuery(name, qtype)
	query.Pseudo = append(query.Pseudo, &dns.COOKIE{Cookie: clientCookie})

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "udp", addr)
	if err != nil {
		t.Fatalf("query %s with cookie: %v", name, err)
	}
	return resp
}

// queryDoHPost sends a DNS query over HTTP DoH (POST).
// It retries up to maxQueryAttempts times on transport errors and SERVFAIL.
func queryDoHPost(t *testing.T, baseURL, name string, qtype uint16, httpClient *http.Client) *dns.Msg {
	t.Helper()

	url := baseURL + "/dns-query"
	var lastErr error
	var lastResp *dns.Msg
	for attempt := 1; attempt <= maxQueryAttempts; attempt++ {
		query := makePlainQuery(name, qtype)
		query.ID = 0 // RFC 8484 s4.1
		if err := query.Pack(); err != nil {
			t.Fatalf("pack query: %v", err)
		}

		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(dnsmsg.Wire(query)))
		if err != nil {
			t.Fatalf("create DoH POST request: %v", err)
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		req = req.WithContext(ctx)

		resp, httpErr := httpClient.Do(req)
		cancel()
		if httpErr != nil {
			lastErr = httpErr
			t.Logf("DoH POST %s (attempt %d/%d): %v", name, attempt, maxQueryAttempts, httpErr)
		} else {
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
				t.Logf("DoH POST %s (attempt %d/%d): HTTP %d, retrying", name, attempt, maxQueryAttempts, resp.StatusCode)
			} else {
				ct := resp.Header.Get("Content-Type")
				if ct != "application/dns-message" {
					resp.Body.Close()
					t.Fatalf("DoH POST Content-Type = %q, want application/dns-message", ct)
				}
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, 65535))
				resp.Body.Close()
				if readErr != nil {
					t.Fatalf("read DoH POST body: %v", readErr)
				}
				msg := new(dns.Msg)
				dnsmsg.SetWire(msg, body)
				if err := msg.Unpack(); err != nil {
					t.Fatalf("unpack DoH POST response: %v", err)
				}
				if msg.Rcode == dns.RcodeServerFailure && attempt < maxQueryAttempts {
					lastResp = msg
					t.Logf("DoH POST %s (attempt %d/%d): SERVFAIL, retrying", name, attempt, maxQueryAttempts)
				} else {
					return msg
				}
			}
		}
		if attempt < maxQueryAttempts {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	if lastErr != nil {
		t.Fatalf("DoH POST to %s: all %d attempts failed: %v", url, maxQueryAttempts, lastErr)
	}
	return lastResp
}

// queryDoHGet sends a DNS query over HTTP DoH (GET).
// It retries up to maxQueryAttempts times on transport errors and SERVFAIL.
func queryDoHGet(t *testing.T, baseURL, name string, qtype uint16, httpClient *http.Client) *dns.Msg {
	t.Helper()

	var lastErr error
	var lastResp *dns.Msg
	for attempt := 1; attempt <= maxQueryAttempts; attempt++ {
		query := makePlainQuery(name, qtype)
		query.ID = 0
		if err := query.Pack(); err != nil {
			t.Fatalf("pack query: %v", err)
		}

		encoded := base64.RawURLEncoding.EncodeToString(dnsmsg.Wire(query))
		url := fmt.Sprintf("%s/dns-query?dns=%s", baseURL, encoded)

		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatalf("create DoH GET request: %v", err)
		}
		req.Header.Set("Accept", "application/dns-message")

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		req = req.WithContext(ctx)

		resp, httpErr := httpClient.Do(req)
		cancel()
		if httpErr != nil {
			lastErr = httpErr
			t.Logf("DoH GET %s (attempt %d/%d): %v", name, attempt, maxQueryAttempts, httpErr)
		} else {
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
				t.Logf("DoH GET %s (attempt %d/%d): HTTP %d, retrying", name, attempt, maxQueryAttempts, resp.StatusCode)
			} else {
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, 65535))
				resp.Body.Close()
				if readErr != nil {
					t.Fatalf("read DoH GET body: %v", readErr)
				}
				msg := new(dns.Msg)
				dnsmsg.SetWire(msg, body)
				if err := msg.Unpack(); err != nil {
					t.Fatalf("unpack DoH GET response: %v", err)
				}
				if msg.Rcode == dns.RcodeServerFailure && attempt < maxQueryAttempts {
					lastResp = msg
					t.Logf("DoH GET %s (attempt %d/%d): SERVFAIL, retrying", name, attempt, maxQueryAttempts)
				} else {
					return msg
				}
			}
		}
		if attempt < maxQueryAttempts {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	if lastErr != nil {
		t.Fatalf("DoH GET from %s: all %d attempts failed: %v", baseURL, maxQueryAttempts, lastErr)
	}
	return lastResp
}

// queryDoTOnce performs a single DoT query attempt. It returns the response
// on success, or a non-nil error if dialling, writing, or reading fails.
func queryDoTOnce(t *testing.T, addr string, name string, qtype uint16, tlsCfg *tls.Config) (*dns.Msg, error) {
	t.Helper()
	return exchangeDoTOnce(t, addr, makePlainQuery(name, qtype), tlsCfg)
}

// exchangeDoTOnce sends query over one DoT connection (RFC 7858 framing).
func exchangeDoTOnce(t *testing.T, addr string, query *dns.Msg, tlsCfg *tls.Config) (*dns.Msg, error) {
	t.Helper()
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		addr,
		tlsCfg,
	)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(20 * time.Second)) //nolint:errcheck
	return testutil.ExchangeStream(conn, query)
}

// queryDoT sends a DNS query over DoT and returns the response.
// It retries up to maxQueryAttempts times on transport errors and SERVFAIL.
func queryDoT(t *testing.T, port int, name string, qtype uint16, tlsCfg *tls.Config) *dns.Msg {
	t.Helper()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	var lastErr error
	var lastResp *dns.Msg
	for attempt := 1; attempt <= maxQueryAttempts; attempt++ {
		resp, err := queryDoTOnce(t, addr, name, qtype, tlsCfg)
		if err != nil {
			lastErr = err
			t.Logf("DoT query %s (attempt %d/%d): %v", name, attempt, maxQueryAttempts, err)
			if attempt < maxQueryAttempts {
				time.Sleep(time.Duration(attempt) * time.Second)
			}
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure && attempt < maxQueryAttempts {
			lastResp = resp
			t.Logf("DoT %s (attempt %d/%d): SERVFAIL, retrying", name, attempt, maxQueryAttempts)
			time.Sleep(time.Duration(attempt) * time.Second)
			continue
		}
		return resp
	}
	if lastErr != nil {
		t.Fatalf("DoT query %s: all %d attempts failed: %v", name, maxQueryAttempts, lastErr)
	}
	return lastResp
}

// insecureTLSClient returns a *http.Client that skips certificate verification.
// This is only for testing against servers with self-signed certificates.
func insecureTLSClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
		Timeout: 25 * time.Second,
	}
}

// plainHTTPClient returns a plain HTTP client (no TLS).
func plainHTTPClient() *http.Client {
	return &http.Client{Timeout: 25 * time.Second}
}

// insecureDoTTLS returns a tls.Config that skips verification for DoT tests.
func insecureDoTTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec
}

// findECS searches an OPT record for an ECS option in the Pseudo section.
func findECS(msg *dns.Msg) *dns.SUBNET {
	for _, rr := range msg.Pseudo {
		if s, ok := rr.(*dns.SUBNET); ok {
			return s
		}
	}
	return nil
}

// findNSID searches a message for an NSID option.
func findNSID(msg *dns.Msg) *dns.NSID {
	for _, rr := range msg.Pseudo {
		if n, ok := rr.(*dns.NSID); ok {
			return n
		}
	}
	return nil
}

// findCookie searches a message for a COOKIE option.
func findCookie(msg *dns.Msg) *dns.COOKIE {
	for _, rr := range msg.Pseudo {
		if c, ok := rr.(*dns.COOKIE); ok {
			return c
		}
	}
	return nil
}

// findTCPKeepalive searches a message for a TCP keepalive option.
func findTCPKeepalive(msg *dns.Msg) *dns.TCPKEEPALIVE {
	for _, rr := range msg.Pseudo {
		if k, ok := rr.(*dns.TCPKEEPALIVE); ok {
			return k
		}
	}
	return nil
}

// findPadding searches a message for a PADDING option (RFC 7830).
func findPadding(msg *dns.Msg) *dns.PADDING {
	for _, rr := range msg.Pseudo {
		if p, ok := rr.(*dns.PADDING); ok {
			return p
		}
	}
	return nil
}

// queryWithPaddingTCP sends a DNS query with an EDNS(0) PADDING option over
// plain TCP, which is not encrypted: RFC 7830 s6 rules padding out there.
func queryWithPaddingTCP(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	query := makePlainQuery(name, qtype)
	query.UDPSize = 4096 // must be non-zero for OPT record to be emitted
	query.Pseudo = append(query.Pseudo, &dns.PADDING{Padding: ""})

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "tcp", addr)
	if err != nil {
		t.Fatalf("query %s %s with PADDING over TCP: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

// queryWithPaddingDoT sends a DNS query with an EDNS(0) PADDING option over
// DoT, the encrypted transport RFC 7830 s6 allows padding on.
func queryWithPaddingDoT(t *testing.T, port int, name string, qtype uint16, tlsCfg *tls.Config) *dns.Msg {
	t.Helper()
	query := makePlainQuery(name, qtype)
	query.UDPSize = 4096
	query.Pseudo = append(query.Pseudo, &dns.PADDING{Padding: ""})
	resp, err := exchangeDoTOnce(t, fmt.Sprintf("127.0.0.1:%d", port), query, tlsCfg)
	if err != nil {
		t.Fatalf("query %s %s with PADDING over DoT: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

// queryWithPaddingUDP sends a DNS query with an EDNS(0) PADDING option over UDP.
func queryWithPaddingUDP(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	query := makePlainQuery(name, qtype)
	query.UDPSize = 4096
	query.Pseudo = append(query.Pseudo, &dns.PADDING{Padding: ""})

	c := dns.NewClient()
	c.Transport.ReadTimeout = 20 * time.Second
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	resp, _, err := c.Exchange(ctx, query, "udp", addr)
	if err != nil {
		t.Fatalf("query %s %s with PADDING over UDP: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

// isBlockedIPv4 returns true if the response represents a blocked A query.
// In default "null" mode: NOERROR with 0.0.0.0 answer and EDE Blocked.
// In other modes: EDE Blocked is the primary signal regardless of rcode.
func isBlockedIPv4(resp *dns.Msg) bool {
	return isBlockedResponse(resp)
}

// isBlockedIPv6 returns true if the response represents a blocked AAAA query.
// In default "null" mode: NOERROR with :: answer and EDE Blocked.
// In other modes: EDE Blocked is the primary signal regardless of rcode.
func isBlockedIPv6(resp *dns.Msg) bool {
	return isBlockedResponse(resp)
}

// isBlockedResponse checks for any blocking mode by looking for EDE Blocked,
// which plainConfig and dotOnlyConfig turn on (blocking.ede_code = 15).
func isBlockedResponse(resp *dns.Msg) bool {
	if resp == nil {
		return false
	}
	return hasEDEBlocked(resp)
}

// prefixInfo holds parsed prefix info for building ECS options.
type prefixInfo struct {
	addr netip.Addr
	bits int
	is4  bool
}

func parsePrefix(subnet string) (prefixInfo, error) {
	ip, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return prefixInfo{}, err
	}
	bits, _ := ipnet.Mask.Size()
	is4 := ip.To4() != nil
	if is4 {
		addr, ok := netip.AddrFromSlice(ip.To4())
		if !ok {
			return prefixInfo{}, fmt.Errorf("invalid IPv4 address: %v", ip)
		}
		return prefixInfo{addr: addr.Unmap(), bits: bits, is4: true}, nil
	}
	addr, ok := netip.AddrFromSlice(ip.To16())
	if !ok {
		return prefixInfo{}, fmt.Errorf("invalid IPv6 address: %v", ip)
	}
	return prefixInfo{addr: addr, bits: bits, is4: false}, nil
}

// dotOnlyConfig returns a config with only DoT enabled.
// bootstrap_ip_family is set to "ipv4" for reliability: DoT-only configs
// have no plain-DNS listener for the probe loop in startServerReachable, so
// "auto" could non-deterministically receive IPv6 addresses and fail on
// IPv4-only CI runners.
func dotOnlyConfig(port int, cert *testutil.Cert) *config.Config {
	cfg := liveConfig()
	cfg.Blocking.EDECode = 15 // see plainConfig
	cfg.Downstream.Plain.Enabled = false
	cfg.Downstream.DoH.Enabled = false
	cfg.Downstream.DoT.Enabled = true
	cfg.Downstream.DoT.ListenAddresses = []string{"127.0.0.1"}
	cfg.Downstream.DoT.Port = port
	cfg.Downstream.TLS.CertBase64 = cert.CertB64
	cfg.Downstream.TLS.KeyBase64 = cert.KeyB64
	cfg.UpstreamSettings.TimeoutMS = 5000
	cfg.UpstreamSettings.BootstrapIPFamily = "ipv4"
	return cfg
}

// dohHTTPConfig returns a config with plain + DoH (plaintext HTTP) enabled.
func dohHTTPConfig(plainPort, dohPort int) *config.Config {
	cfg := plainConfig(plainPort)
	cfg.Downstream.DoH.Enabled = true
	cfg.Downstream.DoH.ListenAddresses = []string{"127.0.0.1"}
	cfg.Downstream.DoH.Port = dohPort
	cfg.Downstream.DoH.UsePlaintextHTTP = true
	return cfg
}

// writeE2EListFile writes domain list content to a temporary file and returns
// the file path. The file is cleaned up when the test finishes.
func writeE2EListFile(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "domains.list")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write list file: %v", err)
	}
	return path
}
