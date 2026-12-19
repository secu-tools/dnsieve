// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/domainlist"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// FuzzWhitelistIsWhitelisted fuzz-tests domain name matching in the whitelist
// resolver to ensure no panics on arbitrary input.
func FuzzWhitelistIsWhitelisted(f *testing.F) {
	f.Add("example.com.")
	f.Add("*.example.com.")
	f.Add("sub.example.com.")
	f.Add(".")
	f.Add("")
	f.Add("a")
	f.Add("xn--n3h.example.com.")
	f.Add("very-long-label-that-exceeds-normal-dns-limits.example.com.")

	cfg := &config.WhitelistConfig{
		Enabled: true,
	}
	dir := f.TempDir()
	content := strings.Join([]string{"example.com", "*.safe.net"}, "\n") + "\n"
	listPath := filepath.Join(dir, "fuzz.list")
	os.WriteFile(listPath, []byte(content), 0644)
	list := domainlist.NewDomainList("fuzz", domainlist.ModeAllow, []string{listPath})
	list.Load(nil)
	wl := &WhitelistResolver{cfg: cfg, client: &mockClient{name: "fuzz"}, list: list}

	f.Fuzz(func(t *testing.T, domain string) {
		if t.Context().Err() != nil {
			return
		}
		// Must never panic regardless of input
		_ = wl.IsWhitelisted(domain)
	})
}

// FuzzResolveWithMockResponses fuzz-tests the Resolver's fan-out and
// block-consensus logic with arbitrary DNS wire responses from a single mock
// upstream. This exercises InspectResponse, TTL extraction, and NXDOMAIN
// disambiguation on arbitrary wire bytes.
func FuzzResolveWithMockResponses(f *testing.F) {
	// Seed with valid blocked response (0.0.0.0)
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	blocked := dnsmsg.NewReply(q)
	blocked.Answer = append(blocked.Answer, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.AddrFrom4([4]byte{})},
	})
	if err := blocked.Pack(); err == nil {
		f.Add(blocked.Data)
	}

	// Seed with NXDOMAIN (no authority)
	nx := dnsmsg.NewReply(q)
	nx.Rcode = dns.RcodeNameError
	if err := nx.Pack(); err == nil {
		f.Add(nx.Data)
	}

	// Seed with SERVFAIL
	sf := dnsmsg.NewReply(q)
	sf.Rcode = dns.RcodeServerFailure
	if err := sf.Pack(); err == nil {
		f.Add(sf.Data)
	}

	// Seed with SERVFAIL carrying EDE 15 (Blocked), which is a block
	sfBlocked := dnsmsg.NewReply(q)
	sfBlocked.Rcode = dns.RcodeServerFailure
	sfBlocked.Pseudo = append(sfBlocked.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorBlocked})
	if err := sfBlocked.Pack(); err == nil {
		f.Add(sfBlocked.Data)
	}

	// Seed with normal response
	normal := dnsmsg.NewReply(q)
	normal.Answer = append(normal.Answer, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})
	if err := normal.Pack(); err == nil {
		f.Add(normal.Data)
	}

	// Seed with empty
	f.Add([]byte{})

	// Seed with garbage
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, wireResp []byte) {
		// Parse the wire bytes as a DNS message to use as a mock response.
		// If they're not valid DNS, skip (we're testing the resolver logic, not
		// the parser -- parser fuzz coverage is in dnsmsg/fuzz_test.go).
		mockMsg := new(dns.Msg)
		mockMsg.Data = wireResp
		if err := mockMsg.Unpack(); err != nil {
			return
		}

		query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
		query.RecursionDesired = true
		mockMsg.ID = query.ID

		logger := logging.NewStdoutOnly(logging.DefaultConfig(), "fuzz")
		clients := []Client{
			&mockClient{name: "fuzz-mock", response: mockMsg},
		}
		r := NewResolverFromClients(clients, 500*time.Millisecond, logger)
		r.slowThreshold = 0

		// Use t.Context() so that when the fuzz run ends (fuzztime expired) the
		// Resolve call exits cleanly via context cancellation rather than
		// blocking the goroutine and causing a spurious deadline-exceeded failure.
		result := r.Resolve(t.Context(), query)

		// A blocked result always carries the blocking upstream's answer.
		if result.Blocked && result.BestResponse == nil {
			t.Error("a blocked result must carry a response")
		}
		// With the default signals, only a blocking EDE code makes a
		// SERVFAIL a block.
		if result.Blocked && result.BestResponse != nil &&
			result.BestResponse.Rcode == dns.RcodeServerFailure &&
			!strings.HasPrefix(result.BlockSignal, dnsmsg.SignalPrefixEDE) {
			t.Errorf("SERVFAIL blocked by signal %q, want an EDE code", result.BlockSignal)
		}
		// Nothing usable must never be marked cacheable.
		if result.BestResponse == nil && result.Cacheable {
			t.Error("a result without a response must not be cacheable")
		}
	})
}
