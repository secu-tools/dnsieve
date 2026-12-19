// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
)

func signalsOf(t *testing.T, lists ...[]string) []*dnsmsg.BlockSignals {
	t.Helper()
	out := make([]*dnsmsg.BlockSignals, len(lists))
	for i, l := range lists {
		s, err := dnsmsg.ParseBlockSignals(l)
		if err != nil {
			t.Fatalf("ParseBlockSignals(%q): %v", l, err)
		}
		out[i] = s
	}
	return out
}

func rcodeResp(query *dns.Msg, rcode uint16, ede ...uint16) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Rcode = rcode
	for _, code := range ede {
		resp.UDPSize = 1232 // the OPT record carries the EDE option
		resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: code})
	}
	return resp
}

func addrResp(query *dns.Msg, addr string) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.Header{Name: query.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr(addr)},
	})
	return resp
}

func resolveWith(t *testing.T, clients []Client, signals []*dnsmsg.BlockSignals, query *dns.Msg) *FanOutResult {
	t.Helper()
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	opts := make([]UpstreamOptions, len(signals))
	for i, s := range signals {
		opts[i].Signals = s
	}
	r := NewResolverFromClientsWithOptions(clients, opts, nil, 2*time.Second, logger)
	result := r.Resolve(context.Background(), query)
	if result.WaitAll != nil {
		result.Results = result.WaitAll()
	}
	return result
}

// Upstream A blocks on REFUSED and NXDOMAIN, upstream B only on EDE 18.
// Each is judged by its own list.
func TestResolve_BlockSignals_PerUpstream(t *testing.T) {
	q := makeQuery("blocked.example.com", dns.TypeA)
	signals := signalsOf(t, []string{"refused", "nxdomain"}, []string{"ede:18"})

	tests := []struct {
		name        string
		a, b        *dns.Msg
		wantBlocked bool
		wantBy      string
		wantSignal  string
	}{
		{"A REFUSED", rcodeResp(q, dns.RcodeRefused), addrResp(q, "192.0.2.1"), true, "A", "refused"},
		{"A genuine NXDOMAIN", makeNXDomainResp(q, true), addrResp(q, "192.0.2.1"), true, "A", "nxdomain"},
		{"B REFUSED+EDE 18", addrResp(q, "192.0.2.1"), rcodeResp(q, dns.RcodeRefused, 18), true, "B", "ede:18"},
		{"B SERVFAIL+EDE 18", addrResp(q, "192.0.2.1"), rcodeResp(q, dns.RcodeServerFailure, 18), true, "B", "ede:18"},
		// B does not block on REFUSED, A does not block on EDE 18 or 0.0.0.0.
		{"B plain REFUSED passes", addrResp(q, "192.0.2.1"), rcodeResp(q, dns.RcodeRefused), false, "", ""},
		{"A EDE 18 passes", rcodeResp(q, dns.RcodeServerFailure, 18), addrResp(q, "192.0.2.1"), false, "", ""},
		{"A null IP passes", addrResp(q, "0.0.0.0"), addrResp(q, "192.0.2.1"), false, "", ""},
		{"B NXDOMAIN no SOA passes", addrResp(q, "192.0.2.1"), makeNXDomainResp(q, false), false, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clients := []Client{&mockClient{name: "A", response: tt.a}, &mockClient{name: "B", response: tt.b}}
			result := resolveWith(t, clients, signals, q)
			if result.Blocked != tt.wantBlocked {
				t.Fatalf("Blocked=%v, want %v", result.Blocked, tt.wantBlocked)
			}
			if result.BlockedBy != tt.wantBy || result.BlockSignal != tt.wantSignal {
				t.Errorf("BlockedBy=%q BlockSignal=%q, want %q %q", result.BlockedBy, result.BlockSignal, tt.wantBy, tt.wantSignal)
			}
		})
	}
}

// An unmatched REFUSED (say, a rate limit) is an upstream failure: the other
// upstream's answer is served and nothing is cached. With the default set
// the same REFUSED would have blocked the name.
func TestResolve_BlockSignals_UnmatchedRefusedIsFailure(t *testing.T) {
	q := makeQuery("www.example.com", dns.TypeA)
	clients := func() []Client {
		return []Client{
			&mockClient{name: "A", response: addrResp(q, "192.0.2.1")},
			&mockClient{name: "B", response: rcodeResp(q, dns.RcodeRefused)},
		}
	}

	result := resolveWith(t, clients(), signalsOf(t, nil, []string{"ede:18"}), q)
	if result.Blocked {
		t.Fatalf("unmatched REFUSED blocked the name (signal %q)", result.BlockSignal)
	}
	if result.BestResponse == nil || len(result.BestResponse.Answer) != 1 {
		t.Fatalf("BestResponse=%v, want A's answer", result.BestResponse)
	}
	if result.AllResponded || result.Cacheable {
		t.Errorf("AllResponded=%v Cacheable=%v, want both false", result.AllResponded, result.Cacheable)
	}
	if r := result.Results[1]; r.OK() || !r.Inspect.ServFail {
		t.Errorf("B: OK=%v ServFail=%v, want a failure", r.OK(), r.Inspect.ServFail)
	}

	def := resolveWith(t, clients(), nil, q)
	if !def.Blocked || def.BlockSignal != "refused" {
		t.Errorf("default signals: Blocked=%v signal=%q, want a block by refused", def.Blocked, def.BlockSignal)
	}
}

// When every upstream fails without a matched signal there is no answer.
func TestResolve_BlockSignals_AllUnmatchedFailures(t *testing.T) {
	q := makeQuery("www.example.com", dns.TypeA)
	clients := []Client{
		&mockClient{name: "A", response: rcodeResp(q, dns.RcodeRefused)},
		&mockClient{name: "B", response: rcodeResp(q, dns.RcodeServerFailure, 15)},
	}
	result := resolveWith(t, clients, signalsOf(t, []string{"none"}, []string{"null_ip"}), q)
	if result.Blocked || result.BestResponse != nil || result.Cacheable {
		t.Errorf("Blocked=%v BestResponse=%v Cacheable=%v, want no answer", result.Blocked, result.BestResponse, result.Cacheable)
	}
}

// "none" passes even a null-IP answer through, and caches it.
func TestResolve_BlockSignals_None(t *testing.T) {
	q := makeQuery("ads.example.com", dns.TypeA)
	clients := []Client{&mockClient{name: "A", response: addrResp(q, "0.0.0.0")}}
	result := resolveWith(t, clients, signalsOf(t, []string{"none"}), q)
	if result.Blocked {
		t.Fatal("none must never block")
	}
	if !result.Cacheable || result.BestResponse == nil {
		t.Errorf("Cacheable=%v BestResponse=%v, want a cacheable answer", result.Cacheable, result.BestResponse)
	}
}

// A real block-page address, and a combination signal.
func TestResolve_BlockSignals_BlockPageIPAndCombination(t *testing.T) {
	q := makeQuery("blocked.example.com", dns.TypeA)
	clients := []Client{
		&mockClient{name: "A", response: addrResp(q, "146.112.61.106")},
		&mockClient{name: "B", response: addrResp(q, "192.0.2.1")},
	}
	result := resolveWith(t, clients, signalsOf(t, []string{"ip:146.112.61.104/29"}, nil), q)
	if !result.Blocked || result.BlockSignal != "ip:146.112.61.104/29" {
		t.Errorf("Blocked=%v signal=%q, want a block by the block-page prefix", result.Blocked, result.BlockSignal)
	}

	clients = []Client{&mockClient{name: "A", response: rcodeResp(q, dns.RcodeServerFailure, 18)}}
	result = resolveWith(t, clients, signalsOf(t, []string{"refused+ede:18"}), q)
	if result.Blocked {
		t.Error("refused+ede:18 must not match SERVFAIL+EDE 18")
	}
}

// The first upstream with a matching signal is reported.
func TestResolve_BlockSignals_FirstBlockingUpstreamReported(t *testing.T) {
	q := makeQuery("blocked.example.com", dns.TypeA)
	clients := []Client{
		&mockClient{name: "A", response: makeNXDomainResp(q, false)},
		&mockClient{name: "B", response: makeNXDomainResp(q, false)},
	}
	result := resolveWith(t, clients, signalsOf(t, []string{"ede:15"}, []string{"nxdomain_no_soa"}), q)
	if !result.Blocked || result.BlockedBy != "B" || result.BlockSignal != "nxdomain_no_soa" {
		t.Errorf("Blocked=%v BlockedBy=%q signal=%q, want B by nxdomain_no_soa", result.Blocked, result.BlockedBy, result.BlockSignal)
	}
}

// Missing or nil entries use the default set.
func TestResolve_BlockSignals_MissingEntriesUseDefault(t *testing.T) {
	q := makeQuery("blocked.example.com", dns.TypeA)
	clients := []Client{
		&mockClient{name: "A", response: addrResp(q, "192.0.2.1")},
		&mockClient{name: "B", response: rcodeResp(q, dns.RcodeRefused)},
	}
	for _, signals := range [][]*dnsmsg.BlockSignals{nil, {nil, nil}, signalsOf(t, []string{"none"})} {
		result := resolveWith(t, clients, signals, q)
		if !result.Blocked || result.BlockedBy != "B" || result.BlockSignal != "refused" {
			t.Errorf("signals %v: Blocked=%v BlockedBy=%q signal=%q, want B by refused (default)", signals, result.Blocked, result.BlockedBy, result.BlockSignal)
		}
	}
}

func TestNewResolver_BlockSignalsFromConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{
		{Address: "192.0.2.1:53", Protocol: "udp", BlockSignals: []string{"refused", "nxdomain"}},
		{Address: "192.0.2.2:53", Protocol: "udp"},
		{Address: "192.0.2.3:53", Protocol: "udp", BlockSignals: []string{"none"}},
	}
	r, err := NewResolver(cfg, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer r.Close()
	want := [][]string{{"refused", "nxdomain"}, dnsmsg.DefaultBlockSignalNames, {"none"}}
	for i := range cfg.Upstream {
		if got := r.ups[i].opts.Signals.Names(); !slices.Equal(got, want[i]) {
			t.Errorf("upstream %d signals=%v, want %v", i, got, want[i])
		}
	}
}

func TestNewResolver_InvalidBlockSignals(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{
		{Address: "192.0.2.1:53", Protocol: "udp"},
		{Address: "192.0.2.2:53", Protocol: "udp", BlockSignals: []string{"bogus"}},
	}
	r, err := NewResolver(cfg, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	if err == nil {
		r.Close()
		t.Fatal("want an error for an invalid block signal")
	}
	if !strings.Contains(err.Error(), "192.0.2.2:53") || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("error %q should name the upstream and the entry", err)
	}
}

// Each upstream's name is its configured name, trimmed, or else empty: the
// address is filled in where a name is shown (BlockedByName).
func TestNewResolver_UpstreamNames(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{
		{Address: "https://dns.nextdns.io/abc123", Protocol: "doh", Name: " NextDNS "},
		{Address: "https://dns.nextdns.io/abc123", Protocol: "doh"},
		{Address: "abc123.dns.nextdns.io:853", Protocol: "dot"},
		{Address: "abc123.dns.nextdns.io:853", Protocol: "dot", Name: "NextDNS (DoT)"},
		{Address: "192.0.2.1:53", Protocol: "udp"},
	}
	r, err := NewResolver(cfg, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	defer r.Close()
	want := []string{"NextDNS", "", "", "NextDNS (DoT)", ""}
	for i, w := range want {
		if got := r.ups[i].opts.Name; got != w {
			t.Errorf("upstream %d name=%q, want %q", i, got, w)
		}
	}
}

func TestUpstreamOptions_WithDefaults(t *testing.T) {
	got := UpstreamOptions{}.withDefaults()
	if got.Signals != dnsmsg.DefaultBlockSignals() || got.Name != "" || got.Strategy != config.StrategyFailover {
		t.Errorf("defaults: %+v", got)
	}
	none := dnsmsg.NoBlockSignals()
	got = UpstreamOptions{Signals: none, Name: "Mine", Strategy: config.StrategyRandom}.withDefaults()
	if got.Signals != none || got.Name != "Mine" || got.Strategy != config.StrategyRandom {
		t.Errorf("set fields must be kept: %+v", got)
	}
}

// The blocking upstream's name travels to the fan-out result; the full
// address stays in BlockedBy for logs.
func TestResolve_BlockedByName(t *testing.T) {
	q := makeQuery("ads.example.com", dns.TypeA)
	clients := []Client{
		&mockClient{name: "https://dns.nextdns.io/abc123", response: rcodeResp(q, dns.RcodeRefused)},
		&mockClient{name: "https://other.example/dns-query", response: addrResp(q, "192.0.2.7")},
	}
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	r := NewResolverFromClientsWithOptions(clients, []UpstreamOptions{{Name: "NextDNS"}}, nil, 2*time.Second, logger)
	result := r.Resolve(context.Background(), q)
	if result.WaitAll != nil {
		result.WaitAll()
	}
	if !result.Blocked || result.BlockedByName != "NextDNS" || result.BlockedBy != "https://dns.nextdns.io/abc123" {
		t.Errorf("Blocked=%v BlockedByName=%q BlockedBy=%q", result.Blocked, result.BlockedByName, result.BlockedBy)
	}

	// No name configured: clients see the blocking server's address.
	r = NewResolverFromClientsWithOptions(clients, nil, nil, 2*time.Second, logger)
	result = r.Resolve(context.Background(), q)
	if result.WaitAll != nil {
		result.WaitAll()
	}
	if result.BlockedByName != "https://dns.nextdns.io/abc123" {
		t.Errorf("BlockedByName=%q, want the address", result.BlockedByName)
	}
}
