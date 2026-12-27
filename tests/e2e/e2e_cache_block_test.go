// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/testutil/testproxy"
)

// ============================================================
// Cache behavior
// ============================================================
//
// These run against local upstreams that count their queries: only the count
// shows that an answer came from the cache.

// localAnswer replies to an A query with 192.0.2.1, to an AAAA query with
// 2001:db8::1, to names under blocked.example as a blocking upstream does, and
// to names under missing.example with NXDOMAIN. ttl is the TTL of the records.
func localAnswer(ttl uint32) func(*dns.Msg, string) *dns.Msg {
	return func(q *dns.Msg, _ string) *dns.Msg {
		name := q.Question[0].Header().Name
		resp := dnsmsg.NewReply(q)
		resp.RecursionAvailable = true
		hdr := dns.Header{Name: name, Class: dns.ClassINET, TTL: ttl}
		switch {
		case strings.HasSuffix(name, "missing.example."):
			resp.Rcode = dns.RcodeNameError
			hdr.Name = "example."
			resp.Ns = []dns.RR{&dns.SOA{Hdr: hdr, SOA: rdata.SOA{Ns: "ns.example.", Mbox: "h.example.", Serial: 1, Minttl: ttl}}}
		case strings.HasSuffix(name, "blocked.example."):
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: rdata.A{Addr: netip.IPv4Unspecified()}}}
			resp.Pseudo = []dns.RR{&dns.EDE{InfoCode: dns.ExtendedErrorBlocked}}
		case dns.RRToType(q.Question[0]) == dns.TypeAAAA:
			resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: netip.MustParseAddr("2001:db8::1")}}}
		default:
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}}}
		}
		return resp
	}
}

// startLocal starts DNSieve, as the real binary starts it, in front of a fresh
// localAnswer upstream; edit adjusts the config.
func startLocal(t *testing.T, ttl uint32, edit func(*config.Config)) (int, *testutil.Upstream) {
	t.Helper()
	up := testutil.StartUpstream(t, localAnswer(ttl))
	cfg := testproxy.Config(t, up.Addr)
	cfg.Blocking.EDECode = 15 // isBlockedResponse looks for it
	if edit != nil {
		edit(cfg)
	}
	testproxy.Start(t, cfg)
	return cfg.Downstream.Plain.Port, up
}

// wantCalls fails unless up received n queries.
func wantCalls(t *testing.T, up *testutil.Upstream, n int) {
	t.Helper()
	if got := up.Calls(); got != n {
		t.Errorf("the upstream received %d queries, want %d", got, n)
	}
}

// TestE2E_Cache_Hit verifies that a second identical query is answered from the
// cache, whatever the kind of answer, and that record types are kept apart.
func TestE2E_Cache_Hit(t *testing.T) {
	port, up := startLocal(t, 300, nil)
	for i, q := range []struct {
		name  string
		qtype uint16
		ok    func(*dns.Msg) bool
	}{
		{"www.example", dns.TypeA, func(m *dns.Msg) bool { return m.Rcode == dns.RcodeSuccess && dns.RRToType(m.Answer[0]) == dns.TypeA }},
		{"www.example", dns.TypeAAAA, func(m *dns.Msg) bool {
			return m.Rcode == dns.RcodeSuccess && dns.RRToType(m.Answer[0]) == dns.TypeAAAA
		}},
		{"www.blocked.example", dns.TypeA, isBlockedIPv4},
		{"www.missing.example", dns.TypeA, func(m *dns.Msg) bool { return m.Rcode == dns.RcodeNameError && len(m.Ns) == 1 }},
	} {
		for range 3 {
			if resp := queryUDPEDNS(t, port, q.name, q.qtype); !q.ok(resp) {
				t.Errorf("%s %s: unexpected reply %v", q.name, dns.TypeToString[q.qtype], resp)
			}
		}
		wantCalls(t, up, i+1)
	}
}

// TestE2E_Cache_Disabled verifies that every query is sent upstream with the
// cache off.
func TestE2E_Cache_Disabled(t *testing.T) {
	port, up := startLocal(t, 300, func(c *config.Config) { c.Cache.Enabled = false })
	for range 3 {
		if resp := queryUDP(t, port, "www.example", dns.TypeA); resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("no-cache query: rcode=%s", dns.RcodeToString[resp.Rcode])
		}
	}
	wantCalls(t, up, 3)
}

// TestE2E_Cache_BackgroundRefresh verifies that a query for an entry past its
// renewal point is answered from the cache and has the entry refreshed.
func TestE2E_Cache_BackgroundRefresh(t *testing.T) {
	port, up := startLocal(t, 10, func(c *config.Config) { c.Cache.RenewPercent = 90 })
	queryUDP(t, port, "www.example", dns.TypeA)
	time.Sleep(1500 * time.Millisecond) // 85% of the TTL is left
	resp := queryUDP(t, port, "www.example", dns.TypeA)
	if len(resp.Answer) != 1 || resp.Answer[0].Header().TTL >= 10 {
		t.Errorf("answer %v, want the cached one with its remaining TTL", resp.Answer)
	}
	for deadline := time.Now().Add(3 * time.Second); up.Calls() < 2 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	wantCalls(t, up, 2)
}

// TestE2E_Cache_MinTTL verifies that min_ttl keeps an answer in the cache past
// a shorter TTL.
func TestE2E_Cache_MinTTL(t *testing.T) {
	for minTTL, want := range map[int]int{0: 2, 300: 1} {
		port, up := startLocal(t, 1, func(c *config.Config) {
			c.Cache.MinTTL = minTTL
			c.Cache.RenewPercent = 0
			c.Cache.ServeStale = false
		})
		queryUDP(t, port, "www.example", dns.TypeA)
		time.Sleep(1200 * time.Millisecond)
		queryUDP(t, port, "www.example", dns.TypeA)
		if got := up.Calls(); got != want {
			t.Errorf("min_ttl %d: %d upstream queries, want %d", minTTL, got, want)
		}
	}
}

// ============================================================
// Block detection
// ============================================================

// TestE2E_Block_IPv4 verifies a known blocked domain returns a blocked
// response with EDE Blocked (RFC 8914 code 15). Default null mode responds
// with NOERROR + 0.0.0.0.
func TestE2E_Block_IPv4(t *testing.T) {
	port := findFreePort(t)
	cfg := plainConfig(port)
	cancel := startServer(t, cfg)
	defer cancel()

	resp := queryUDPEDNS(t, port, knownBlockedDomain, dns.TypeA)
	if isBlockedIPv4(resp) {
		t.Logf("block IPv4: confirmed EDE Blocked (rcode=%s)", dns.RcodeToString[resp.Rcode])
	} else {
		t.Errorf("%s was not blocked (rcode=%s answers=%v)",
			knownBlockedDomain, dns.RcodeToString[resp.Rcode], resp.Answer)
	}
}

// TestE2E_Block_IPv6 verifies a blocked domain returns a blocked response
// with EDE Blocked for AAAA queries. Default null mode responds with
// NOERROR + ::.
func TestE2E_Block_IPv6(t *testing.T) {
	port := findFreePort(t)
	cfg := plainConfig(port)
	cancel := startServer(t, cfg)
	defer cancel()

	resp := queryUDPEDNS(t, port, knownBlockedDomain, dns.TypeAAAA)
	if isBlockedIPv6(resp) {
		t.Logf("block IPv6: confirmed EDE Blocked (rcode=%s)", dns.RcodeToString[resp.Rcode])
	} else {
		t.Errorf("%s AAAA was not blocked (rcode=%s answers=%v)",
			knownBlockedDomain, dns.RcodeToString[resp.Rcode], resp.Answer)
	}
}

// TestE2E_Block_NeverLeaked verifies a blocked domain response never contains
// real routable IP addresses. In default null mode the answer contains
// 0.0.0.0 (A) or :: (AAAA) which are non-routable placeholders.
func TestE2E_Block_NeverLeaked(t *testing.T) {
	port := findFreePort(t)
	cfg := plainConfig(port)
	cfg.Cache.Enabled = true
	cancel := startServer(t, cfg)
	defer cancel()

	for i := 0; i < 3; i++ {
		resp := queryUDPEDNS(t, port, knownBlockedDomain, dns.TypeA)
		if !isBlockedResponse(resp) {
			t.Errorf("attempt %d: %s was not blocked (answers=%v)", i+1, knownBlockedDomain, resp.Answer)
		} else {
			for _, rr := range resp.Answer {
				if a, ok := rr.(*dns.A); ok {
					if a.Addr != netip.AddrFrom4([4]byte{0, 0, 0, 0}) {
						t.Errorf("attempt %d: blocked response leaked real IP %s",
							i+1, a.Addr)
					}
				}
			}
		}
	}
}
