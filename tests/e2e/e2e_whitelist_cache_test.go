// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build e2e

package e2e

import (
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// ============================================================
// Whitelist caching end-to-end tests
// ============================================================

// startWhitelisted is startLocal with a second counting upstream as the
// whitelist resolver, used for the listed name.
func startWhitelisted(t *testing.T, listed string, ttl uint32, edit func(*config.Config)) (port int, up, wl *testutil.Upstream) {
	t.Helper()
	// Unlike the blocking upstream, it has an address for every name.
	wl = testutil.StartUpstream(t, func(q *dns.Msg, network string) *dns.Msg {
		resp := localAnswer(ttl)(q, network)
		resp.Pseudo = nil
		for _, rr := range resp.Answer {
			if a, ok := rr.(*dns.A); ok {
				a.Addr = a.Addr.Next()
			}
		}
		return resp
	})
	port, up = startLocal(t, ttl, func(c *config.Config) {
		c.Whitelist.Enabled = true
		c.Whitelist.ListFiles = []string{writeE2EListFile(t, listed+"\n")}
		c.Whitelist.ResolverAddress = wl.Addr
		c.Whitelist.ResolverProtocol = "udp"
		if edit != nil {
			edit(c)
		}
	})
	return port, up, wl
}

// TestE2E_Whitelist_Cache_Hit verifies that a whitelisted name is asked once,
// of the whitelist resolver only, and then answered from the cache, also when
// the other upstreams block it.
func TestE2E_Whitelist_Cache_Hit(t *testing.T) {
	for _, name := range []string{"www.example", "www.blocked.example"} {
		port, up, wl := startWhitelisted(t, name, 300, nil)
		for range 3 {
			resp := queryUDPEDNS(t, port, name, dns.TypeA)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || isBlockedIPv4(resp) {
				t.Errorf("%s: %v, want the whitelist resolver's answer", name, resp)
			}
		}
		wantCalls(t, wl, 1)
		wantCalls(t, up, 0)
	}
}

// TestE2E_Whitelist_Cache_MinTTL verifies that min_ttl applies to whitelisted
// names.
func TestE2E_Whitelist_Cache_MinTTL(t *testing.T) {
	port, _, wl := startWhitelisted(t, "www.example", 1, func(c *config.Config) { c.Cache.MinTTL = 300 })
	queryUDP(t, port, "www.example", dns.TypeA)
	time.Sleep(1200 * time.Millisecond)
	queryUDP(t, port, "www.example", dns.TypeA)
	wantCalls(t, wl, 1)
}

// TestE2E_Whitelist_Cache_Disabled verifies that when cache is disabled,
// every whitelist query reaches the whitelist resolver.
func TestE2E_Whitelist_Cache_Disabled(t *testing.T) {
	port, up, wl := startWhitelisted(t, "www.example", 300, func(c *config.Config) { c.Cache.Enabled = false })
	for range 3 {
		queryUDP(t, port, "www.example", dns.TypeA)
	}
	wantCalls(t, wl, 3)
	wantCalls(t, up, 0)
}

// TestE2E_Whitelist_NonWhitelisted_UsesNormalPath verifies that a domain NOT
// in the whitelist is resolved and cached by way of the normal upstreams.
func TestE2E_Whitelist_NonWhitelisted_UsesNormalPath(t *testing.T) {
	port, up, wl := startWhitelisted(t, "safe.example", 300, nil)
	for range 2 {
		queryUDP(t, port, "www.example", dns.TypeA)
		if resp := queryUDPEDNS(t, port, "www.blocked.example", dns.TypeA); !isBlockedIPv4(resp) {
			t.Errorf("www.blocked.example: %v, want a block", resp)
		}
	}
	wantCalls(t, up, 2)
	wantCalls(t, wl, 0)
}
