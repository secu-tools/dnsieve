// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

// The TTLs a client is given, through the real handler:
//
//	fresh answer  each record gets max(TTL, cache.client_min_ttl); no cap
//	cache hit     each record gets max(min(TTL, time left), client_min_ttl)
//	negative      an authority SOA's TTL (and, without DNSSEC, its MINIMUM)
//	              is raised to cache.negative_min_ttl
//	unconfirmed   (an upstream failed, or they disagree on NXDOMAIN) each
//	              record gets min(TTL, cache.stale_ttl); no minimum applies
//	blocked       records and SOA carry cache.client_blocked_ttl, capped at
//	              the time left on a cache hit
//
// Cache-Control max-age is the lowest answer or authority TTL sent.

import (
	"bytes"
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// newTTLTestHandler builds a handler over one mock upstream per response,
// with DefaultConfig adjusted by mutate.
func newTTLTestHandler(t *testing.T, mutate func(*config.Config), responses ...*dns.Msg) (*Handler, *cache.Cache) {
	t.Helper()
	cfg := config.DefaultConfig()
	if mutate != nil {
		mutate(cfg)
	}
	return buildTestHandler(cfg, nil, nil, mockClients(responses), nil)
}

func aRecord(name string, ttl uint32, addr string) *dns.A {
	return &dns.A{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: ttl},
		A:   rdata.A{Addr: netip.MustParseAddr(addr)},
	}
}

func answerWithTTL(query *dns.Msg, ttl uint32) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Answer = append(resp.Answer, aRecord(query.Question[0].Header().Name, ttl, "93.184.216.34"))
	return resp
}

// negativeAnswer is an NXDOMAIN (rcode 3) or NODATA (rcode 0) with an
// authority SOA of the given TTL and MINIMUM.
func negativeAnswer(query *dns.Msg, rcode uint16, ttl, minimum uint32) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Rcode = rcode
	resp.Ns = append(resp.Ns, &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: ttl},
		SOA: rdata.SOA{Ns: "ns1.example.com.", Mbox: "admin.example.com.", Serial: 1, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: minimum},
	})
	return resp
}

func soaOf(t *testing.T, resp *dns.Msg) *dns.SOA {
	t.Helper()
	for _, rr := range resp.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	t.Fatalf("no SOA in authority section: %v", resp.Ns)
	return nil
}

func TestClientTTL_FreshAnswerKeepsLongTTL(t *testing.T) {
	query := makeQuery("long.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, answerWithTTL(query, 86400))
	resp := h.HandleQuery(context.Background(), query)
	if got := resp.Answer[0].Header().TTL; got != 86400 {
		t.Errorf("TTL = %d, want 86400 (no upper cap)", got)
	}
}

func TestClientTTL_DefaultPassesUpstreamTTLThrough(t *testing.T) {
	query := makeQuery("cdn.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, answerWithTTL(query, 20))
	resp := h.HandleQuery(context.Background(), query)
	if got := resp.Answer[0].Header().TTL; got != 20 {
		t.Errorf("TTL = %d, want 20 (client_min_ttl defaults to 0)", got)
	}
}

func TestClientTTL_FloorRaisesEachRecord(t *testing.T) {
	query := makeQuery("multi.example.com", dns.TypeA)
	up := dnsmsg.NewReply(query)
	up.Answer = append(up.Answer,
		&dns.CNAME{Hdr: dns.Header{Name: "multi.example.com.", Class: dns.ClassINET, TTL: 7200}, CNAME: rdata.CNAME{Target: "edge.example.net."}},
		aRecord("edge.example.net.", 30, "1.2.3.4"),
	)
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientMinTTL = 600 }, up)
	resp := h.HandleQuery(context.Background(), query)
	if a, b := resp.Answer[0].Header().TTL, resp.Answer[1].Header().TTL; a != 7200 || b != 600 {
		t.Errorf("TTLs = %d, %d; want 7200, 600", a, b)
	}
}

func TestClientTTL_CacheKeepsUpstreamTTL(t *testing.T) {
	query := makeQuery("cdn.example.com", dns.TypeA)
	h, c := newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientMinTTL = 600 }, answerWithTTL(query, 20))
	h.HandleQuery(context.Background(), query)
	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("answer not cached")
	}
	stored := new(dns.Msg)
	stored.Data = entry.Data
	if err := stored.Unpack(); err != nil {
		t.Fatalf("unpack cached entry: %v", err)
	}
	if got := stored.Answer[0].Header().TTL; got != 20 {
		t.Errorf("cached TTL = %d, want the upstream 20", got)
	}
	if lifetime := time.Until(entry.ExpiresAt); lifetime < 50*time.Second || lifetime > 60*time.Second {
		t.Errorf("cache lifetime = %v, want about the 60s min_ttl floor", lifetime)
	}
}

func TestClientTTL_CacheHitCappedThenFloored(t *testing.T) {
	query := makeQuery("long.example.com", dns.TypeA)
	h, c := newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientMinTTL = 600; c.Cache.RenewPercent = 0 }, answerWithTTL(query, 86400))
	h.HandleQuery(context.Background(), query)
	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("answer not cached")
	}

	entry.ExpiresAt = time.Now().Add(4000*time.Second + 500*time.Millisecond)
	if got := h.HandleQuery(context.Background(), query).Answer[0].Header().TTL; got != 4000 {
		t.Errorf("hit TTL = %d, want 4000 (capped at time left)", got)
	}

	entry.ExpiresAt = time.Now().Add(5*time.Second + 500*time.Millisecond)
	if got := h.HandleQuery(context.Background(), query).Answer[0].Header().TTL; got != 600 {
		t.Errorf("hit TTL = %d, want 600 (floor after cap)", got)
	}
}

func TestClientTTL_NegativeMinimum(t *testing.T) {
	for _, rcode := range []uint16{dns.RcodeNameError, dns.RcodeSuccess} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			query := makeQuery("missing.example.com", dns.TypeA)
			h, _ := newTTLTestHandler(t, nil, negativeAnswer(query, rcode, 60, 60))
			soa := soaOf(t, h.HandleQuery(context.Background(), query))
			if soa.Hdr.TTL != 600 || soa.Minttl != 600 {
				t.Errorf("SOA TTL=%d MINIMUM=%d, want 600/600", soa.Hdr.TTL, soa.Minttl)
			}
		})
	}
}

func TestClientTTL_NegativeMinimumLeavesMinimumForDNSSECClient(t *testing.T) {
	query := makeQueryDO("missing.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, negativeAnswer(query, dns.RcodeNameError, 60, 60))
	soa := soaOf(t, h.HandleQuery(context.Background(), query))
	if soa.Hdr.TTL != 600 || soa.Minttl != 60 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 600/60", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestClientTTL_NegativeMinimumZeroLeavesSOA(t *testing.T) {
	query := makeQuery("missing.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.NegativeMinTTL = 0 }, negativeAnswer(query, dns.RcodeNameError, 45, 30))
	soa := soaOf(t, h.HandleQuery(context.Background(), query))
	// RFC 2308 section 5: the TTL is the lesser of the two.
	if soa.Hdr.TTL != 30 || soa.Minttl != 30 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 30/30", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestClientTTL_NegativeMinimumOnCacheHit(t *testing.T) {
	query := makeQuery("missing.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, negativeAnswer(query, dns.RcodeNameError, 60, 60))
	h.HandleQuery(context.Background(), query)
	soa := soaOf(t, h.HandleQuery(context.Background(), query))
	if soa.Hdr.TTL != 600 || soa.Minttl != 600 {
		t.Errorf("cached SOA TTL=%d MINIMUM=%d, want 600/600", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestClientTTL_BlockedUsesClientBlockedTTL(t *testing.T) {
	for _, mode := range []string{dnsmsg.BlockingModeNull, dnsmsg.BlockingModeNXDomain, dnsmsg.BlockingModeNODATA} {
		t.Run(mode, func(t *testing.T) {
			query := makeQuery("ads.example.com", dns.TypeA)
			h, _ := newTTLTestHandler(t, func(c *config.Config) {
				c.Blocking.Mode = mode
				c.Cache.ClientBlockedTTL = 10
				c.Cache.ClientMinTTL = 600
				c.Cache.NegativeMinTTL = 600
			}, makeBlockedResp(query))
			resp := h.HandleQuery(context.Background(), query)
			ttl, ok := dnsmsg.LowestTTL(resp)
			if !ok || ttl != 10 {
				t.Errorf("lowest TTL = %d (%v), want 10: the floors do not apply to blocks", ttl, ok)
			}
			if mode != dnsmsg.BlockingModeNull {
				if soa := soaOf(t, resp); soa.Minttl != 10 {
					t.Errorf("SOA MINIMUM = %d, want 10", soa.Minttl)
				}
			}
		})
	}
}

func TestClientTTL_BlockedDefaultIs86400(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, makeBlockedResp(query))
	resp := h.HandleQuery(context.Background(), query)
	if got := resp.Answer[0].Header().TTL; got != 86400 {
		t.Errorf("blocked TTL = %d, want 86400", got)
	}
}

func TestClientTTL_BlacklistUsesClientBlockedTTL(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientBlockedTTL = 3600 }, answerWithTTL(query, 300))
	h.blacklist = testDomainList(t, []string{"ads.example.com"})
	resp := h.HandleQuery(context.Background(), query)
	if got := resp.Answer[0].Header().TTL; got != 3600 {
		t.Errorf("blacklist TTL = %d, want 3600", got)
	}
}

func TestClientTTL_BlockedCacheHitCappedAtTimeLeft(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.BlockedTTL = 500; c.Cache.RenewPercent = 0 }, makeBlockedResp(query))
	h.HandleQuery(context.Background(), query)
	resp := h.HandleQuery(context.Background(), query)
	if got := resp.Answer[0].Header().TTL; got > 500 || got < 490 {
		t.Errorf("cached blocked TTL = %d, want about 500 (the time left)", got)
	}
}

// dohPost sends query through the DoH handler and returns the reply's
// Cache-Control header and message.
func dohPost(t *testing.T, h *Handler, query *dns.Msg) (string, *dns.Msg) {
	t.Helper()
	query.ID = 0
	if err := query.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(append([]byte(nil), dnsmsg.Wire(query)...)))
	req.Header.Set("Content-Type", "application/dns-message")
	w := httptest.NewRecorder()
	dohHandler(w, req, h, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	resp := new(dns.Msg)
	dnsmsg.SetWire(resp, w.Body.Bytes())
	if err := resp.Unpack(); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	return w.Result().Header.Get("Cache-Control"), resp
}

func TestClientTTL_DoHMaxAgeIsLowestTTLSent(t *testing.T) {
	query := makeQuery("long.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, answerWithTTL(query, 86400))
	if cc, _ := dohPost(t, h, query); cc != "public, max-age=86400" {
		t.Errorf("Cache-Control = %q, want max-age=86400 (no 1800 cap)", cc)
	}

	query = makeQuery("cdn.example.com", dns.TypeA)
	h, _ = newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientMinTTL = 600 }, answerWithTTL(query, 20))
	if cc, _ := dohPost(t, h, query); cc != "public, max-age=600" {
		t.Errorf("Cache-Control = %q, want max-age=600", cc)
	}
}

func TestClientTTL_DoHNegativeMaxAge(t *testing.T) {
	query := makeQuery("missing.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.NegativeMinTTL = 700 }, negativeAnswer(query, dns.RcodeNameError, 60, 60))
	if cc, _ := dohPost(t, h, query); cc != "public, max-age=700" {
		t.Errorf("Cache-Control = %q, want max-age=700", cc)
	}
}

func TestClientTTL_DoHBlockedRefusedGetsMaxAge(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, func(c *config.Config) {
		c.Blocking.Mode = dnsmsg.BlockingModeRefused
		c.Cache.ClientBlockedTTL = 3600
	}, makeBlockedResp(query))
	cc, resp := dohPost(t, h, query)
	if resp.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %s, want REFUSED", dns.RcodeToString[resp.Rcode])
	}
	if cc != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q, want max-age=3600", cc)
	}
}

func TestClientTTL_DoHBlockedNullMaxAge(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, nil, makeBlockedResp(query))
	if cc, _ := dohPost(t, h, query); cc != "public, max-age=86400" {
		t.Errorf("Cache-Control = %q, want max-age=86400", cc)
	}
}

func TestClientTTL_DoHEmptyAnswerUsesFloor(t *testing.T) {
	query := makeQuery("empty.example.com", dns.TypeA)
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientMinTTL = 450 }, dnsmsg.NewReply(query))
	if cc, _ := dohPost(t, h, query); cc != "public, max-age=450" {
		t.Errorf("Cache-Control = %q, want max-age=450", cc)
	}
}

func TestClientTTL_DoHServfailNoStore(t *testing.T) {
	query := makeQuery("down.example.com", dns.TypeA)
	fail := dnsmsg.NewReply(query)
	fail.Rcode = dns.RcodeServerFailure
	h, _ := newTTLTestHandler(t, nil, fail)
	if cc, _ := dohPost(t, h, query); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}

// TestClientTTL_Unconfirmed: an answer that not every upstream confirmed is
// not cached, and a client may keep it for cache.stale_ttl at most.
func TestClientTTL_Unconfirmed(t *testing.T) {
	const name = "some.example.com"
	query := func() *dns.Msg { return makeQuery(name, dns.TypeA) }
	answer := func(ttl uint32) *dns.Msg { return answerWithTTL(query(), ttl) }
	nxdomain := negativeAnswer(query(), dns.RcodeNameError, 300, 300)
	servfail := dnsmsg.NewReply(query())
	servfail.Rcode = dns.RcodeServerFailure
	raise := func(c *config.Config) { c.Cache.ClientMinTTL, c.Cache.NegativeMinTTL = 600, 700 }

	for _, tc := range []struct {
		name    string
		mutate  func(*config.Config)
		replies []*dns.Msg
		wantTTL uint32
		wantCC  string
	}{
		{"an upstream failed", nil, []*dns.Msg{answer(86400), servfail}, 30, "public, max-age=30"},
		{"minimums do not apply", raise, []*dns.Msg{servfail, answer(5)}, 5, "public, max-age=5"},
		{"TTL 0 stays 0", raise, []*dns.Msg{answer(0), servfail}, 0, "public, max-age=0"},
		{"follows stale_ttl, serve_stale off", func(c *config.Config) { c.Cache.StaleTTL, c.Cache.ServeStale = 7, false },
			[]*dns.Msg{answer(300), servfail}, 7, "public, max-age=7"},
		{"negative answer", raise, []*dns.Msg{nxdomain, servfail}, 30, "public, max-age=30"},
		{"disagreement, NXDOMAIN first", raise, []*dns.Msg{nxdomain, answer(300)}, 30, "public, max-age=30"},
		{"disagreement, answer first", raise, []*dns.Msg{answer(300), nxdomain}, 30, "public, max-age=30"},
		{"no records", raise, []*dns.Msg{dnsmsg.NewReply(query()), servfail}, 0, "public, max-age=0"},
		{"block with a failed upstream is unchanged", raise, []*dns.Msg{makeBlockedResp(query()), servfail}, 86400, "public, max-age=86400"},
		{"confirmed answer is unchanged", raise, []*dns.Msg{answer(5), answer(5)}, 600, "public, max-age=600"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, c := newTTLTestHandler(t, tc.mutate, tc.replies...)
			cc, resp := dohPost(t, h, query())
			if cc != tc.wantCC {
				t.Errorf("Cache-Control = %q, want %q", cc, tc.wantCC)
			}
			if got, ok := dnsmsg.LowestTTL(resp); ok && got != tc.wantTTL {
				t.Errorf("TTL = %d, want %d", got, tc.wantTTL)
			}
			if len(resp.Answer) == 0 && len(resp.Ns) > 0 && soaOf(t, resp).Minttl != 300 {
				t.Errorf("SOA MINIMUM = %d, want the upstream 300", soaOf(t, resp).Minttl)
			}
			if entry, _ := c.Get(query()); tc.wantTTL <= 30 && entry != nil {
				t.Error("the answer was cached")
			}
		})
	}
}

func TestReplyInfo_CapsEmptyTTLAtTimeLeft(t *testing.T) {
	h, _ := newTTLTestHandler(t, func(c *config.Config) { c.Cache.ClientMinTTL = 600; c.Cache.ClientBlockedTTL = 86400 })
	if got := h.answerInfo(0).emptyTTL; got != 600 {
		t.Errorf("fresh answer emptyTTL = %d, want 600", got)
	}
	if got := h.answerInfo(100).emptyTTL; got != 100 {
		t.Errorf("hit answer emptyTTL = %d, want 100", got)
	}
	if info := h.blockedInfo(500); !info.blocked || info.emptyTTL != 500 {
		t.Errorf("hit blocked info = %+v, want blocked, 500", info)
	}
	if got := h.blockedInfo(0).emptyTTL; got != 86400 {
		t.Errorf("fresh blocked emptyTTL = %d, want 86400", got)
	}
}

func TestTTLSetting_Clamps(t *testing.T) {
	cases := map[int]uint32{-5: 0, 0: 0, 600: 600, config.MaxRecordTTL: config.MaxRecordTTL}
	// Above the maximum only exists where int is wider than 32 bits; on
	// 32-bit platforms MaxRecordTTL is already the largest int.
	if above := int64(config.MaxRecordTTL) + 1; above <= math.MaxInt {
		cases[int(above)] = config.MaxRecordTTL
	}
	for in, want := range cases {
		if got := ttlSetting(in); got != want {
			t.Errorf("ttlSetting(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestServerTTL_MinTTLZeroDoesNotCacheZeroTTLAnswer(t *testing.T) {
	query := makeQuery("zero.example.com", dns.TypeA)
	h, c := newTTLTestHandler(t, func(c *config.Config) { c.Cache.MinTTL = 0 }, answerWithTTL(query, 0))
	h.HandleQuery(context.Background(), query)
	if e, _ := c.Get(query); e != nil {
		t.Error("a 0-TTL answer was cached with min_ttl 0")
	}
}

func TestServerTTL_MinTTLZeroKeepsAnswerForItsOwnTTL(t *testing.T) {
	query := makeQuery("short.example.com", dns.TypeA)
	h, c := newTTLTestHandler(t, func(c *config.Config) { c.Cache.MinTTL = 0 }, answerWithTTL(query, 60))
	h.HandleQuery(context.Background(), query)
	e, _ := c.Get(query)
	if e == nil {
		t.Fatal("answer not cached")
	}
	if life := e.ExpiresAt.Sub(e.InsertedAt); life != 60*time.Second {
		t.Errorf("lifetime = %v, want 60s (no floor)", life)
	}
}

func TestServerTTL_BlockedTTLZeroDoesNotCacheBlocks(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeA)
	h, c := newTTLTestHandler(t, func(c *config.Config) { c.Cache.BlockedTTL = 0 }, makeBlockedResp(query))
	resp := h.HandleQuery(context.Background(), query)
	if got := resp.Answer[0].Header().TTL; got != 86400 {
		t.Errorf("client TTL = %d, want client_blocked_ttl 86400 (independent of blocked_ttl)", got)
	}
	if e, _ := c.Get(query); e != nil {
		t.Error("a block was cached with blocked_ttl 0")
	}
}

// A whitelisted reply with no records served from the cache gets a DoH
// max-age no longer than the cache entry has left, as on the general cache
// path: the client_min_ttl floor must not outlive the cached copy.
func TestClientTTL_WhitelistCacheHitEmptyReplyCappedAtTimeLeft(t *testing.T) {
	query := makeQuery("safe.example.com", dns.TypeA)
	empty := dnsmsg.NewReply(query) // NOERROR, no records
	cfg := config.DefaultConfig()
	cfg.Cache.MinTTL = 30
	cfg.Cache.ClientMinTTL = 600
	cfg.Whitelist = config.WhitelistConfig{Enabled: true}
	c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, 0)
	wl := upstream.NewWhitelistResolverFromClient(&mockUpstreamClient{name: "wl", response: empty},
		&cfg.Whitelist, testDomainList(t, []string{"safe.example.com"}))
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	resolver := upstream.NewResolverFromClients(nil, 2*time.Second, logger)
	h := NewHandler(resolver, wl, nil, c, logger, cfg)

	if _, info := h.handle(context.Background(), query); info.emptyTTL != 600 {
		t.Fatalf("fresh reply emptyTTL = %d, want client_min_ttl 600", info.emptyTTL)
	}
	_, info := h.handle(context.Background(), makeQuery("safe.example.com", dns.TypeA))
	if info.emptyTTL == 0 || info.emptyTTL > 30 {
		t.Errorf("cached reply emptyTTL = %d, want 1..30 (the entry's time left)", info.emptyTTL)
	}
}
