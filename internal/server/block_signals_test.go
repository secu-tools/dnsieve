// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// newSignalTestHandler builds a handler whose upstream i answers responses[i]
// and is judged by signals[i]; a missing or nil entry uses the default set.
func newSignalTestHandler(t *testing.T, logger *logging.Logger, responses []*dns.Msg, signals [][]string) (*Handler, *cache.Cache) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Cache.MaxEntries = 100
	c := cache.New(100, 3600, 5, 0)

	opts := make([]upstream.UpstreamOptions, len(responses))
	for i := range responses {
		var entries []string
		if i < len(signals) {
			entries = signals[i]
		}
		s, err := dnsmsg.ParseBlockSignals(entries)
		if err != nil {
			t.Fatalf("ParseBlockSignals(%q): %v", entries, err)
		}
		opts[i].Signals = s
	}
	return buildTestHandler(cfg, c, logger, mockClients(responses), opts)
}

func refusedResp(query *dns.Msg, ede ...uint16) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Rcode = dns.RcodeRefused
	for _, code := range ede {
		resp.UDPSize = 1232
		resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: code})
	}
	return resp
}

func blockEDEText(resp *dns.Msg) string {
	for _, rr := range resp.Pseudo {
		if ede, ok := rr.(*dns.EDE); ok && ede.InfoCode == dns.ExtendedErrorBlocked {
			return ede.ExtraText
		}
	}
	return ""
}

// A REFUSED that the upstream's signals do not cover is not a block: the
// client gets the other upstream's answer and nothing is cached.
func TestHandleQuery_BlockSignals_UnmatchedRefusedNotBlocked(t *testing.T) {
	q := makeQuery("www.example.com", dns.TypeA)
	h, c := newSignalTestHandler(t, nil,
		[]*dns.Msg{makeNormalResp(q), refusedResp(q)},
		[][]string{nil, {"ede:18"}})

	resp := h.HandleQuery(context.Background(), q)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
		t.Fatalf("rcode=%s answers=%d, want the other upstream's answer", dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
	if blockEDEText(resp) != "" {
		t.Error("a passed response must not carry the Blocked EDE")
	}
	if c.Len() != 0 {
		t.Errorf("cache holds %d entries; a partial result must not be cached", c.Len())
	}
}

// With only that upstream, the client gets SERVFAIL, not a block.
func TestHandleQuery_BlockSignals_OnlyUpstreamUnmatchedIsServFail(t *testing.T) {
	q := makeQuery("www.example.com", dns.TypeA)
	h, _ := newSignalTestHandler(t, nil, []*dns.Msg{refusedResp(q)}, [][]string{{"ede:18"}})
	resp := h.HandleQuery(context.Background(), q)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode=%s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
}

// A matched signal blocks the name, names the upstream in the EDE and is
// cached as a block.
func TestHandleQuery_BlockSignals_MatchedBlocks(t *testing.T) {
	q := makeQuery("blocked.example.com", dns.TypeA)
	h, c := newSignalTestHandler(t, nil,
		[]*dns.Msg{makeNormalResp(q), refusedResp(q, 18)},
		[][]string{{"none"}, {"ede:18"}})

	resp := h.HandleQuery(context.Background(), q)
	if len(resp.Answer) != 1 {
		t.Fatalf("answers=%d, want the null-mode block answer", len(resp.Answer))
	}
	if a, ok := resp.Answer[0].(*dns.A); !ok || a.Addr != netip.IPv4Unspecified() {
		t.Errorf("answer=%v, want 0.0.0.0", resp.Answer[0])
	}
	if got := blockEDEText(resp); got != "Blocked (mock-1)" {
		t.Errorf("EDE text=%q, want Blocked (mock-1)", got)
	}
	if c.Len() == 0 {
		t.Error("the block should be cached")
	}
}

// "none" upstreams forward a null-IP answer untouched.
func TestHandleQuery_BlockSignals_NonePassesNullIP(t *testing.T) {
	q := makeQuery("ads.example.com", dns.TypeA)
	up := dnsmsg.NewReply(q)
	up.Answer = append(up.Answer, &dns.A{
		Hdr: dns.Header{Name: "ads.example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.IPv4Unspecified()},
	})
	h, _ := newSignalTestHandler(t, nil, []*dns.Msg{up}, [][]string{{"none"}})
	resp := h.HandleQuery(context.Background(), q)
	if blockEDEText(resp) != "" {
		t.Error("none must not produce a block")
	}
}

// The JSON event names the matched signal per upstream and in the message.
func TestJSONEvent_BlockSignal(t *testing.T) {
	q := makeQuery("blocked.example.com", dns.TypeA)
	var buf testutil.SyncBuffer
	logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "json", Synchronous: true}, "test")
	h, _ := newSignalTestHandler(t, logger,
		[]*dns.Msg{makeNormalResp(q), refusedResp(q)},
		[][]string{nil, {"refused"}})

	h.HandleQuery(context.Background(), q)

	// An early block logs once every upstream has answered.
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(buf.String(), `"block_signal"`) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	out := bytes.NewBufferString(buf.String())
	obj := parseDNSQueryEvent(t, out)
	if msg, _ := obj["message"].(string); !strings.Contains(msg, "blocked by mock-1 (refused)") {
		t.Errorf("message=%q, want it to name the upstream and the signal", obj["message"])
	}
	ups, _ := dnsSubObj(t, obj)["upstream"].([]interface{})
	if len(ups) != 2 {
		t.Fatalf("upstream entries=%d, want 2", len(ups))
	}
	u0, _ := ups[0].(map[string]interface{})
	u1, _ := ups[1].(map[string]interface{})
	if _, ok := u0["block_signal"]; ok {
		t.Errorf("unblocked upstream must not carry block_signal: %v", u0)
	}
	if u1["block_signal"] != "refused" || u1["blocked"] != true {
		t.Errorf("blocking upstream: %v, want blocked with block_signal=refused", u1)
	}
}

func TestBlockedByText(t *testing.T) {
	tests := []struct {
		by, signal, want string
	}{
		{"dns.quad9.net", "nxdomain_no_soa", "dns.quad9.net (nxdomain_no_soa)"},
		{"dns.quad9.net", "", "dns.quad9.net"},
		{"", "", ""},
	}
	for _, tt := range tests {
		got := blockedByText(&upstream.FanOutResult{BlockedBy: tt.by, BlockSignal: tt.signal})
		if got != tt.want {
			t.Errorf("blockedByText(%q, %q)=%q, want %q", tt.by, tt.signal, got, tt.want)
		}
	}
}

func TestBuildUpstreamInfos_BlockSignal(t *testing.T) {
	msg := new(dns.Msg)
	msg.Rcode = dns.RcodeRefused
	results := []*upstream.Result{
		{Index: 0, Client: "a", Msg: msg, Inspect: dnsmsg.InspectResult{Blocked: true, BlockSignal: "refused", Rcode: dns.RcodeRefused}},
		{Index: 1, Client: "b", Msg: msg, Inspect: dnsmsg.InspectResult{ServFail: true, Rcode: dns.RcodeRefused}},
	}
	infos := buildUpstreamInfos(results, 0)
	if infos[0].BlockSignal != "refused" || !infos[0].Blocked {
		t.Errorf("info[0]=%+v, want blocked by refused", infos[0])
	}
	if infos[1].BlockSignal != "" || infos[1].Blocked || !infos[1].ServFail {
		t.Errorf("info[1]=%+v, want a failure without a signal", infos[1])
	}
}

// A configured name replaces the upstream address in the EDE text; without
// one the full address is shown, as before names existed.
func TestHandleQuery_BlockEDEUsesUpstreamName(t *testing.T) {
	q := makeQuery("ads.example.com", dns.TypeA)
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	tests := []struct {
		client, name, want string
	}{
		{"abc123.dns.nextdns.io:853", "NextDNS", "Blocked (NextDNS)"},
		{"https://dns.nextdns.io/abc123", "NextDNS", "Blocked (NextDNS)"},
		{"abc123.dns.nextdns.io:853", "", "Blocked (abc123.dns.nextdns.io:853)"},
		{"https://dns.nextdns.io/abc123", "", "Blocked (https://dns.nextdns.io/abc123)"},
	}
	for _, tt := range tests {
		resolver := upstream.NewResolverFromClientsWithOptions([]upstream.Client{
			&mockUpstreamClient{name: tt.client, response: refusedResp(q)},
		}, []upstream.UpstreamOptions{{Name: tt.name}}, nil, 2*time.Second, 50*time.Millisecond, logger)
		h := NewHandler(resolver, nil, nil, cache.New(100, 3600, 5, 0), logger, config.DefaultConfig())
		if got := blockEDEText(h.HandleQuery(context.Background(), q)); got != tt.want {
			t.Errorf("client %q name %q: EDE text=%q, want %q", tt.client, tt.name, got, tt.want)
		}
	}
}
