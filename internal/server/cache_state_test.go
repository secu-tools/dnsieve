// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// What a cache entry, a failed lookup and a background refresh do to the
// queries that follow, step by step. dnsieve-cfw runs the same steps in
// test/integration/cache_state.test.js: keep the two alike.

// stepClient is an upstream that does what reply says at the time.
type stepClient struct {
	name  string
	reply string
	calls atomic.Int32
}

func (s *stepClient) Query(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	s.calls.Add(1)
	switch s.reply {
	case "one":
		return answerWithTTL(q, 100), nil
	case "zero": // the same answer, not to be cached
		return answerWithTTL(q, 0), nil
	case "nx": // SOA TTL 7200, MINIMUM 150
		return negativeAnswer(q, dns.RcodeNameError, 7200, 150), nil
	case "block":
		return makeBlockedResp(q), nil
	case "late block":
		time.Sleep(50 * time.Millisecond)
		return makeBlockedResp(q), nil
	case "servfail":
		r := dnsmsg.NewReply(q)
		r.Rcode = dns.RcodeServerFailure
		return r, nil
	}
	return nil, errors.New("connection refused")
}
func (s *stepClient) String() string { return s.name }
func (s *stepClient) Close()         {}

// step is one client query, at seconds after the start, with the two upstreams
// behaving as a and b. asked is how many upstream queries it causes, counting
// a background refresh.
type step struct {
	at    int
	a, b  string
	reply string // one, nx, blocked, stale or servfail
	asked int32
}

var cacheStateTests = []struct {
	name  string
	edit  func(*config.CacheConfig)
	steps []step
}{
	{name: "a block replaces the old answer though another upstream failed first", steps: []step{
		{0, "one", "one", "one", 2},
		{95, "fail", "late block", "one", 2},
		{96, "fail", "fail", "blocked", 0},
	}},
	{name: "a first lookup keeps a block found after a failure", steps: []step{
		{0, "fail", "late block", "blocked", 2},
		{1, "fail", "fail", "blocked", 0},
	}},
	{name: "a block that is not cached removes the old answer", edit: func(c *config.CacheConfig) { c.BlockedTTL = 0 }, steps: []step{
		{0, "one", "one", "one", 2},
		{95, "block", "block", "one", 2},
		{96, "block", "block", "blocked", 2},
		{97, "fail", "fail", "servfail", 2},
	}},
	{name: "an answer that is not cached removes the old one", edit: func(c *config.CacheConfig) { c.MinTTL = 0 }, steps: []step{
		{0, "one", "one", "one", 2},
		{95, "zero", "zero", "one", 2},
		{96, "zero", "zero", "one", 2},
		{97, "fail", "fail", "servfail", 2},
	}},
	{name: "a refresh only some upstreams answered is not repeated at once", edit: func(c *config.CacheConfig) { c.StaleRecheck = 3 }, steps: []step{
		{0, "one", "one", "one", 2},
		{92, "one", "fail", "one", 2},
		{93, "one", "fail", "one", 0},
		{94, "one", "fail", "one", 0},
		{96, "one", "fail", "one", 2},
		{97, "one", "fail", "one", 0},
		// Expired: the pause is for refreshes only, and the upstreams
		// answer, so nothing is stale.
		{101, "one", "fail", "one", 2},
		{102, "one", "fail", "one", 2},
	}},
	{name: "a refresh no upstream answered is a failed lookup", steps: []step{
		{0, "one", "one", "one", 2},
		{95, "fail", "servfail", "one", 2},
		{96, "one", "one", "one", 0},
		{101, "one", "one", "stale", 0},
		{124, "one", "one", "stale", 0},
		{126, "one", "one", "one", 2},
		{127, "fail", "fail", "one", 0},
	}},
	{name: "a failed lookup is not repeated at once, and later each time", steps: []step{
		{0, "fail", "servfail", "servfail", 2},
		{1, "one", "one", "servfail", 0},
		{2, "fail", "fail", "servfail", 2},
		{5, "one", "one", "servfail", 0},
		{6, "fail", "fail", "servfail", 2},
		{13, "one", "one", "servfail", 0},
		{14, "one", "one", "one", 2},
		{15, "fail", "fail", "one", 0},
	}},
	{name: "the wait stops growing at the recheck time", edit: func(c *config.CacheConfig) { c.FailureTTL = 20 }, steps: []step{
		{0, "fail", "fail", "servfail", 2},
		{19, "fail", "fail", "servfail", 0},
		{20, "fail", "fail", "servfail", 2},
		{49, "fail", "fail", "servfail", 0},
		{50, "fail", "fail", "servfail", 2},
		{79, "fail", "fail", "servfail", 0},
		{80, "fail", "fail", "servfail", 2},
	}},
	{name: "a failure time above the recheck time is cut to it", edit: func(c *config.CacheConfig) { c.FailureTTL = 40 }, steps: []step{
		{0, "fail", "fail", "servfail", 2},
		{29, "fail", "fail", "servfail", 0},
		{30, "fail", "fail", "servfail", 2},
		{59, "fail", "fail", "servfail", 0},
		{60, "fail", "fail", "servfail", 2},
	}},
	{name: "a failure long after the last one starts over", steps: []step{
		{0, "fail", "fail", "servfail", 2},
		{2, "fail", "fail", "servfail", 2},
		{36, "fail", "fail", "servfail", 2},
		{37, "fail", "fail", "servfail", 0},
		{38, "fail", "fail", "servfail", 2},
	}},
	{name: "an answer ends the failures in a row", steps: []step{
		{0, "fail", "fail", "servfail", 2},
		{2, "fail", "fail", "servfail", 2},
		{6, "one", "fail", "one", 2}, // not cached
		{7, "fail", "fail", "servfail", 2},
		{8, "fail", "fail", "servfail", 0},
		{9, "fail", "fail", "servfail", 2},
	}},
	{name: "a negative answer is kept for the SOA MINIMUM", steps: []step{
		{0, "nx", "nx", "nx", 2},
		{130, "fail", "fail", "nx", 0},
		{151, "nx", "nx", "nx", 2},
	}},
}

func TestCacheState(t *testing.T) {
	for _, tc := range cacheStateTests {
		t.Run(tc.name, func(t *testing.T) {
			logger := quietLogger() // its goroutine outlives the test
			synctest.Test(t, func(t *testing.T) {
				cfg := config.DefaultConfig()
				cfg.Cache.MinTTL = 100
				if tc.edit != nil {
					tc.edit(&cfg.Cache)
				}
				a, b := &stepClient{name: "a"}, &stepClient{name: "b"}
				c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, cfg.Cache.RenewPercent)
				h, _ := buildTestHandler(cfg, c, logger, []upstream.Client{a, b}, nil)
				c.SetRefreshFunc(h.refreshFunc())
				start := time.Now()
				for _, s := range tc.steps {
					time.Sleep(time.Until(start.Add(time.Duration(s.at) * time.Second)))
					a.reply, b.reply = s.a, s.b
					before, stale := a.calls.Load()+b.calls.Load(), outcomes(h).Stale
					resp := h.HandleQuery(context.Background(), makeQuery("p.example.com", dns.TypeA))
					time.Sleep(200 * time.Millisecond) // let a refresh finish
					synctest.Wait()

					got := "one"
					switch {
					case outcomes(h).Stale > stale:
						got = "stale"
					case resp.Rcode == dns.RcodeServerFailure:
						got = "servfail"
					case resp.Rcode == dns.RcodeNameError:
						got = "nx"
					case dnsmsg.InspectResponse(resp).Blocked:
						got = "blocked"
					}
					asked := a.calls.Load() + b.calls.Load() - before
					if got != s.reply || asked != s.asked {
						t.Fatalf("at %d s: reply %s with %d upstream queries, want %s with %d", s.at, got, asked, s.reply, s.asked)
					}
				}
			})
		})
	}
}

// A failed whitelist resolver query is remembered too, apart from the other
// upstreams, and is counted and logged as not asked.
func TestRecentFailure_Whitelist(t *testing.T) {
	logger := quietLogger() // its goroutine outlives the test
	synctest.Test(t, func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Whitelist = config.WhitelistConfig{Enabled: true}
		wlClient, up := &stepClient{name: "wl", reply: "servfail"}, &stepClient{name: "up", reply: "one"}
		wl := upstream.NewWhitelistResolverFromClient(wlClient, &cfg.Whitelist, testDomainList(t, []string{"*.allowed.example"}))
		resolver := upstream.NewResolverFromClients([]upstream.Client{up}, 2*time.Second, logger)
		h := NewHandler(resolver, wl, nil, cache.New(100, 3600, 60, 0), logger, cfg)
		ask := func() uint16 {
			return h.HandleQuery(context.Background(), makeQuery("www.allowed.example.", dns.TypeA)).Rcode
		}
		for range 3 {
			if rcode := ask(); rcode != dns.RcodeServerFailure {
				t.Fatalf("rcode %s, want SERVFAIL", dns.RcodeToString[rcode])
			}
		}
		if wlClient.calls.Load() != 1 || outcomes(h).RecentFailure != 2 {
			t.Errorf("asked %d times, %d recent failures; want 1 and 2", wlClient.calls.Load(), outcomes(h).RecentFailure)
		}
		if o := h.gate.resolve(context.Background(), makeQuery("www.allowed.example.", dns.TypeA)); o.err != nil {
			t.Errorf("the other upstreams are held back too: %v", o.err)
		}
		time.Sleep(2 * time.Second)
		wlClient.reply = "one"
		if rcode := ask(); rcode != dns.RcodeSuccess {
			t.Errorf("after the wait: rcode %s", dns.RcodeToString[rcode])
		}
	})
}

// Without the cache nothing is remembered.
func TestRecentFailure_CacheOff(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false
	up := &stepClient{name: "up", reply: "fail"}
	resolver := upstream.NewResolverFromClients([]upstream.Client{up}, 2*time.Second, quietLogger())
	h := NewHandler(resolver, nil, nil, nil, quietLogger(), cfg)
	for range 3 {
		h.HandleQuery(context.Background(), makeQuery("p.example.com", dns.TypeA))
	}
	if up.calls.Load() != 3 {
		t.Errorf("asked %d times, want 3", up.calls.Load())
	}
}
