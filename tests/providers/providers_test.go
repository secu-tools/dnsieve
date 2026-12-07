// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build providers

// Package providers contains DNS provider-specific blocking verification tests.
// These tests query real DNS filtering servers to verify that blocked domains
// are correctly identified and that non-blocked domains pass through.
//
// Run with: go test -tags providers ./tests/providers/ -v -timeout 120s
//
// Provider list and their blocking mechanisms:
//
//	Quad9 (dns.quad9.net)                        - NXDOMAIN without authority section
//	Cloudflare Security (security.cloudflare-dns.com)  - Returns 0.0.0.0
//	Cloudflare Family (family.cloudflare-dns.com)      - Returns 0.0.0.0
//	AdGuard Default (dns.adguard-dns.com)              - Returns 0.0.0.0
//	AdGuard Family (family.adguard-dns.com)            - Returns 0.0.0.0
//	CleanBrowsing Family (family-filter-dns.cleanbrowsing.org) - NXDOMAIN or 0.0.0.0
//	OpenDNS FamilyShield (208.67.222.123)              - Block page IP in 146.112.61.104/29
//	Control D (freedns.controld.com)                   - Returns 0.0.0.0
//
// Each provider lists the test domains it blocked when the list was last
// checked. A block test fails when one of them is no longer detected: either
// block detection broke, or the provider dropped the domain and the list needs
// updating. Either way a passing run means blocking was actually exercised.
package providers

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// Test domains the providers publish, or block by list, for checking a filter.
const (
	quad9TestDomain     = "isitblocked.org"           // Quad9's block test name
	cloudflareMalware   = "malware.testcategory.com"  // Cloudflare's malware test name
	cloudflarePhishing  = "phishing.testcategory.com" // Cloudflare's phishing test name
	adultTestDomain     = "exampleadultsite.com"      // OpenDNS's adult-content test name
	phishingTestDomain  = "internetbadguys.com"       // OpenDNS's phishing test name
	adNetworkTestDomain = "doubleclick.net"           // on AdGuard's ad-blocking lists
)

// openDNSSignals detects OpenDNS's block pages, which answer with an address
// in 146.112.61.104/29 rather than 0.0.0.0 (see docs/configuration.md).
var openDNSSignals = []string{"default", "ip:146.112.61.104/29"}

// knownSafeDomain is a domain that should never be blocked.
var knownSafeDomains = []string{
	"example.com",
	"example.net",
	"example.org",
}

type provider struct {
	name     string
	protocol string // "doh", "dot", "udp"
	address  string
	// blocks are domains this provider blocks; each must be detected.
	blocks []string
	// signals is the provider's block_signals; nil means the default set.
	signals []string
	// zeroIP is true for a provider that blocks with 0.0.0.0.
	zeroIP bool
}

var (
	quad9Blocks         = []string{quad9TestDomain}
	cloudflareSecBlocks = []string{cloudflareMalware, cloudflarePhishing}
	cloudflareFamBlocks = []string{cloudflareMalware, adultTestDomain}
	adGuardBlocks       = []string{adNetworkTestDomain}
	controlDBlocks      = []string{phishingTestDomain}
	openDNSBlocks       = []string{adultTestDomain}
)

var providers = []provider{
	// DoH providers
	{"Quad9-DoH", "doh", "https://dns.quad9.net/dns-query", quad9Blocks, nil, false},
	{"Cloudflare-Security-DoH", "doh", "https://security.cloudflare-dns.com/dns-query", cloudflareSecBlocks, nil, true},
	{"Cloudflare-Family-DoH", "doh", "https://family.cloudflare-dns.com/dns-query", cloudflareFamBlocks, nil, true},
	{"AdGuard-Default-DoH", "doh", "https://dns.adguard-dns.com/dns-query", adGuardBlocks, nil, true},
	{"AdGuard-Family-DoH", "doh", "https://family.adguard-dns.com/dns-query", adGuardBlocks, nil, true},
	{"ControlD-Malware-DoH", "doh", "https://freedns.controld.com/p2/dns-query", controlDBlocks, nil, true},

	// DoT providers
	{"Quad9-DoT", "dot", "dns.quad9.net:853", quad9Blocks, nil, false},
	// 1.1.1.2's certificate names security.cloudflare-dns.com, not the IP,
	// so the hostname is what verifies (and is what the IP serves).
	{"Cloudflare-Security-DoT", "dot", "security.cloudflare-dns.com:853", cloudflareSecBlocks, nil, true},
	{"AdGuard-Default-DoT", "dot", "dns.adguard-dns.com:853", adGuardBlocks, nil, true},
	{"ControlD-Malware-DoT", "dot", "p2.freedns.controld.com:853", controlDBlocks, nil, true},

	// Plain DNS providers
	{"Quad9-UDP", "udp", "9.9.9.9:53", quad9Blocks, nil, false},
	{"Cloudflare-Security-UDP", "udp", "1.1.1.2:53", cloudflareSecBlocks, nil, true},
	{"OpenDNS-FamilyShield-UDP", "udp", "208.67.222.123:53", openDNSBlocks, openDNSSignals, false},
	{"ControlD-Malware-UDP", "udp", "76.76.2.2:53", controlDBlocks, nil, true},
}

func newClient(t *testing.T, p provider) upstream.Client {
	t.Helper()
	var (
		c   upstream.Client
		err error
	)
	switch p.protocol {
	case "doh":
		c, err = upstream.NewDoHClient(p.address, upstream.TLSOptions{}, "auto", upstream.ResolveDisabled, 0, nil)
	case "dot":
		c, err = upstream.NewDoTClient(p.address, upstream.TLSOptions{}, "ipv4", upstream.ResolveDisabled, 0, nil)
	case "udp":
		c, err = upstream.NewPlainClient(p.address)
	default:
		t.Fatalf("unknown protocol: %s", p.protocol)
	}
	if err != nil {
		t.Fatalf("create %s client: %v", p.name, err)
	}
	return c
}

// blockSignals compiles the provider's block_signals as the resolver would.
func blockSignals(t *testing.T, p provider) *dnsmsg.BlockSignals {
	t.Helper()
	s, err := dnsmsg.ParseBlockSignals(p.signals)
	if err != nil {
		t.Fatalf("%s block_signals: %v", p.name, err)
	}
	return s
}

func makeProviderQuery(domain string, qtype uint16) *dns.Msg {
	q := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(domain), qtype)
	q.RecursionDesired = true
	return q
}

func queryProvider(t *testing.T, client upstream.Client, signals *dnsmsg.BlockSignals, domain string, qtype uint16) (*dns.Msg, dnsmsg.InspectResult) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.Query(ctx, makeProviderQuery(domain, qtype))
	if err != nil {
		t.Fatalf("query %s: %v", domain, err)
	}
	return resp, signals.Inspect(resp)
}

// TestProviders_SafeDomainNotBlocked verifies that well-known safe domains
// are NOT blocked by any provider.
func TestProviders_SafeDomainNotBlocked(t *testing.T) {
	for _, p := range providers {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			client := newClient(t, p)
			signals := blockSignals(t, p)
			for _, domain := range knownSafeDomains {
				t.Run(domain, func(t *testing.T) {
					resp, result := queryProvider(t, client, signals, domain, dns.TypeA)
					if result.Blocked {
						t.Errorf("%s blocked safe domain %s (rcode=%s signal=%s)",
							p.name, domain, dns.RcodeToString[resp.Rcode], result.BlockSignal)
					}
					if len(resp.Answer) == 0 && resp.Rcode == dns.RcodeSuccess {
						t.Logf("Warning: %s returned NODATA for %s", p.name, domain)
					}
				})
			}
		})
	}
}

// TestProviders_BlockedDomainDetected verifies that each provider blocks its
// test domains and that the block is detected with the provider's signals.
func TestProviders_BlockedDomainDetected(t *testing.T) {
	for _, p := range providers {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			if len(p.blocks) == 0 {
				t.Fatalf("%s has no test domain, so its blocking is never checked", p.name)
			}
			client := newClient(t, p)
			signals := blockSignals(t, p)
			for _, domain := range p.blocks {
				t.Run(domain, func(t *testing.T) {
					resp, result := queryProvider(t, client, signals, domain, dns.TypeA)
					t.Logf("%s for %s: rcode=%s blocked=%v signal=%s answers=%d ns=%d",
						p.name, domain, dns.RcodeToString[resp.Rcode],
						result.Blocked, result.BlockSignal, len(resp.Answer), len(resp.Ns))
					if !result.Blocked {
						t.Errorf("%s: block of %s not detected (rcode=%s answers=%v); "+
							"either detection broke or the provider no longer blocks it",
							p.name, domain, dns.RcodeToString[resp.Rcode], resp.Answer)
					}
				})
			}
		})
	}
}

// TestProviders_BlockedResponseIsZeroIP verifies that a provider which blocks
// with an address answers 0.0.0.0 for its test domains.
func TestProviders_BlockedResponseIsZeroIP(t *testing.T) {
	for _, p := range providers {
		if !p.zeroIP {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			client := newClient(t, p)
			signals := blockSignals(t, p)
			for _, domain := range p.blocks {
				verifyZeroIPBlock(t, client, signals, p.name, domain)
			}
		})
	}
}

func verifyZeroIPBlock(t *testing.T, client upstream.Client, signals *dnsmsg.BlockSignals, providerName, domain string) {
	t.Helper()
	resp, result := queryProvider(t, client, signals, domain, dns.TypeA)
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.Addr == netip.AddrFrom4([4]byte{}) {
			if !result.Blocked {
				t.Errorf("%s: 0.0.0.0 for %s was not detected as a block", providerName, domain)
			}
			return
		}
	}
	t.Errorf("%s: no 0.0.0.0 answer for blocked %s (rcode=%s answers=%v)",
		providerName, domain, dns.RcodeToString[resp.Rcode], resp.Answer)
}

// TestProviders_Quad9_NXDOMAIN_NoAuthority verifies that Quad9 returns
// NXDOMAIN without authority section for blocked domains.
func TestProviders_Quad9_NXDOMAIN_NoAuthority(t *testing.T) {
	client, err := upstream.NewDoHClient("https://dns.quad9.net/dns-query", upstream.TLSOptions{}, "auto", upstream.ResolveDisabled, 0, nil)
	if err != nil {
		t.Fatalf("create Quad9 client: %v", err)
	}

	for _, domain := range quad9Blocks {
		t.Run(domain, func(t *testing.T) {
			resp, result := queryProvider(t, client, dnsmsg.DefaultBlockSignals(), domain, dns.TypeA)
			t.Logf("Quad9 %s: rcode=%s blocked=%v signal=%s ns_count=%d",
				domain, dns.RcodeToString[resp.Rcode], result.Blocked, result.BlockSignal, len(resp.Ns))
			if resp.Rcode != dns.RcodeNameError || len(resp.Ns) != 0 {
				t.Errorf("Quad9 %s: rcode=%s ns=%d, want NXDOMAIN with no authority section",
					domain, dns.RcodeToString[resp.Rcode], len(resp.Ns))
			}
			if !result.Blocked {
				t.Error("InspectResponse should detect Quad9 block")
			}
		})
	}
}

// TestProviders_GenuineNXDOMAIN_HasAuthority verifies that genuine NXDOMAIN
// responses contain an authority section (SOA record), so they are not
// mistaken for a Quad9 block.
func TestProviders_GenuineNXDOMAIN_HasAuthority(t *testing.T) {
	client, err := upstream.NewDoHClient("https://dns.quad9.net/dns-query", upstream.TLSOptions{}, "auto", upstream.ResolveDisabled, 0, nil)
	if err != nil {
		t.Fatalf("create client: %v", err)
	}

	domain := "this-domain-definitely-does-not-exist-dnsieve-test.com"
	resp, result := queryProvider(t, client, dnsmsg.DefaultBlockSignals(), domain, dns.TypeA)

	t.Logf("Genuine NXDOMAIN for %s: rcode=%s ns_count=%d blocked=%v",
		domain, dns.RcodeToString[resp.Rcode], len(resp.Ns), result.Blocked)
	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("rcode=%s, want NXDOMAIN for a name that does not exist", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Ns) == 0 {
		t.Error("genuine NXDOMAIN has no authority section")
	}
	if result.Blocked {
		t.Errorf("genuine NXDOMAIN should NOT be marked as blocked (signal=%s)", result.BlockSignal)
	}
}
