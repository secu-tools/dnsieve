// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// The upstream lookup limit (upstream_settings.max_concurrent_lookups).

// limitConfig is the default config with the cache on and the given limit.
func limitConfig(n int) *config.Config {
	cfg := config.DefaultConfig()
	cfg.UpstreamSettings.MaxConcurrentLookups = n
	return cfg
}

// limitReport builds a statistics report for h.
func limitReport(h *Handler) stats.Report {
	return stats.NewReporter(h.stats, stats.Sources{
		LookupLimit: h.cfg.UpstreamSettings.MaxConcurrentLookups,
	}).Build("test")
}

// holdSlots takes n lookup slots, as n lookups in flight would, and returns
// a func giving them back.
func holdSlots(t *testing.T, h *Handler, n int) func() {
	t.Helper()
	for i := range n {
		if !h.gate.acquire() {
			t.Fatalf("slot %d of %d not available", i+1, n)
		}
	}
	return func() {
		for range n {
			h.gate.release()
		}
	}
}

// A miss that finds every slot taken gets SERVFAIL at once without asking
// the upstreams; once lookups finish, misses go upstream again.
func TestLookupLimit_TurnsAwayOverLimit(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, limitConfig(2), up)

	var wg sync.WaitGroup
	for _, name := range []string{"one.example.com.", "two.example.com."} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := h.HandleQuery(context.Background(), makeQuery(name, dns.TypeA)); r.Rcode != dns.RcodeSuccess {
				t.Errorf("%s: rcode %s", name, dns.RcodeToString[r.Rcode])
			}
		}()
	}
	waitFor(t, "two lookups in flight", func() bool { return up.calls.Load() == 2 })

	start := time.Now()
	resp := h.HandleQuery(context.Background(), makeQuery("three.example.com.", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("over the limit: rcode %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("turned-away reply took %v; it must not wait for a slot", d)
	}
	if !resp.RecursionAvailable {
		t.Error("RA not set on the turned-away reply")
	}
	if up.calls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2 (the third lookup must not start)", up.calls.Load())
	}

	close(up.release)
	wg.Wait()
	if r := h.HandleQuery(context.Background(), makeQuery("four.example.com.", dns.TypeA)); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("after lookups finished: rcode %s", dns.RcodeToString[r.Rcode])
	}

	rep := limitReport(h)
	if rep.Queries.ByAnswer.TurnedAway != 1 || rep.Upstream.TurnedAway != 1 {
		t.Errorf("turned away: answers %d, upstream %d; want 1 and 1",
			rep.Queries.ByAnswer.TurnedAway, rep.Upstream.TurnedAway)
	}
	if rep.Upstream.PeakInFlight != 2 || rep.Upstream.LookupLimit != 2 {
		t.Errorf("peak %d limit %d, want 2 and 2", rep.Upstream.PeakInFlight, rep.Upstream.LookupLimit)
	}
	if rep.Upstream.FanOuts != 3 {
		t.Errorf("fan-outs = %d, want 3 (a turned-away lookup is not one)", rep.Upstream.FanOuts)
	}
	if rep.Cache.Misses != 4 {
		t.Errorf("cache misses = %d, want 4 (a turned-away query is a miss)", rep.Cache.Misses)
	}
	if h.gate.active.Load() != 0 || len(h.gate.slots) != 0 {
		t.Errorf("slots not all released: active %d, held %d", h.gate.active.Load(), len(h.gate.slots))
	}
}

// Queries joining a lookup already in flight do not take a slot, so a limit
// of 1 still serves any number of clients asking for the same name.
func TestLookupLimit_SharedQueriesDoNotCount(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, limitConfig(1), up)

	const n = 6
	key := h.gate.key(makeQuery("same.example.com.", dns.TypeA))
	var wg sync.WaitGroup
	resps := make([]*dns.Msg, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resps[i] = h.HandleQuery(context.Background(), makeQuery("same.example.com.", dns.TypeA))
		}()
	}
	waitFor(t, "queries to line up", func() bool { return h.gate.fanOuts.waiting(key) == n-1 })
	close(up.release)
	wg.Wait()
	for i, r := range resps {
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Errorf("reply %d: rcode %s, %d answers", i, dns.RcodeToString[r.Rcode], len(r.Answer))
		}
	}
	if rep := limitReport(h); rep.Upstream.TurnedAway != 0 || rep.Upstream.Shared != n-1 {
		t.Errorf("turned away %d, shared %d; want 0 and %d", rep.Upstream.TurnedAway, rep.Upstream.Shared, n-1)
	}
}

// Queries that turn up while a turned-away lookup is being answered share
// its result; they are not counted as shared lookups or saved queries.
func TestLookupLimit_TurnedAwayResultNotCountedAsShared(t *testing.T) {
	up := newGatedClient("up")
	close(up.release)
	h, _ := sharedTestHandler(t, limitConfig(1), up)
	release := holdSlots(t, h, 1)
	defer release()

	// Call the gate the way a joining query would see a turned-away run.
	key := h.gate.key(makeQuery("join.example.com.", dns.TypeA))
	s, _, _ := h.gate.fanOuts.do(key, func() *sharedFanOut {
		return &sharedFanOut{err: errTurnedAway}
	}, nil)
	if res, ok := s.ownCopy(); !ok || res != nil {
		t.Fatalf("own copy of a turned-away result: %+v ok=%v", res, ok)
	}
	if o := h.gate.resolve(context.Background(), makeQuery("join.example.com.", dns.TypeA)); !errors.Is(o.err, errTurnedAway) || o.res != nil {
		t.Fatalf("lookup over the limit: %+v, want turned away", o)
	}
	if rep := limitReport(h); rep.Upstream.Shared != 0 || rep.Upstream.Saved != 0 {
		t.Errorf("shared %d saved %d, want 0", rep.Upstream.Shared, rep.Upstream.Saved)
	}
}

// With serve-stale on, a turned-away miss gets the stale answer. The
// upstreams did not fail, so no failure recheck window starts: the next
// query, with a slot free, asks them again.
func TestLookupLimit_ServesStale(t *testing.T) {
	t.Parallel()
	cfg := staleConfig()
	cfg.UpstreamSettings.MaxConcurrentLookups = 1
	up := newStaleClient()
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("stale.example.com.", dns.TypeA)
	primeAndExpire(t, h, q)

	release := holdSlots(t, h, 1)
	resp := h.HandleQuery(context.Background(), makeQuery("stale.example.com.", dns.TypeA))
	release()
	if resp.Rcode != dns.RcodeSuccess || !hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Fatalf("rcode %s EDE %v, want a stale answer", dns.RcodeToString[resp.Rcode], edeCodes(resp))
	}
	if up.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1 (the priming query only)", up.calls.Load())
	}

	up.set(modeAnswer, "192.0.2.9", 0)
	resp = h.HandleQuery(context.Background(), makeQuery("stale.example.com.", dns.TypeA))
	if got := answerAddr(t, resp); got != "192.0.2.9" || hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Fatalf("after the slot freed: %s (EDE %v), want a fresh 192.0.2.9", got, edeCodes(resp))
	}
	o := outcomes(h)
	if o.Stale != 1 || o.TurnedAway != 0 {
		t.Errorf("stale %d turned away %d; want 1 and 0 (a stale reply is counted as stale)", o.Stale, o.TurnedAway)
	}
	if rep := limitReport(h); rep.Upstream.TurnedAway != 1 {
		t.Errorf("turned-away lookups = %d, want 1", rep.Upstream.TurnedAway)
	}
}

// Whitelist resolver queries count against the limit too.
func TestLookupLimit_Whitelist(t *testing.T) {
	cfg := limitConfig(1)
	cfg.Cache.Enabled = true
	cfg.Whitelist = config.WhitelistConfig{Enabled: true}
	wlClient := newGatedClient("whitelist-resolver")
	close(wlClient.release)
	wl := upstream.NewWhitelistResolverFromClient(wlClient, &cfg.Whitelist, testDomainList(t, []string{"*.allowed.example"}))
	resolver := upstream.NewResolverFromClients([]upstream.Client{newGatedClient("up")}, 2*time.Second, quietLogger())
	c := cache.New(100, 3600, 1, 0)
	h := NewHandler(resolver, wl, nil, c, quietLogger(), cfg)

	release := holdSlots(t, h, 1)
	resp := h.HandleQuery(context.Background(), makeQuery("www.allowed.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s, want SERVFAIL", dns.RcodeToString[resp.Rcode])
	}
	if wlClient.calls.Load() != 0 {
		t.Fatalf("whitelist resolver asked %d times over the limit", wlClient.calls.Load())
	}
	if o := outcomes(h); o.TurnedAway != 1 {
		t.Errorf("turned away = %d, want 1", o.TurnedAway)
	}

	// A refresh of a whitelisted name over the limit is skipped.
	h.refreshFunc(time.Second)(makeQuery("www.allowed.example.", dns.TypeA))
	if got := h.stats.RefreshCount(stats.RefreshSkipped); got != 1 {
		t.Errorf("skipped refreshes = %d, want 1", got)
	}
	release()

	if r := h.HandleQuery(context.Background(), makeQuery("www.allowed.example.", dns.TypeA)); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("with a slot free: rcode %s", dns.RcodeToString[r.Rcode])
	}
}

// A background refresh over the limit is skipped and leaves the entry as it
// is: no failure is recorded against it.
func TestLookupLimit_RefreshSkipped(t *testing.T) {
	up := newGatedClient("up")
	close(up.release)
	h, c := sharedTestHandler(t, limitConfig(1), up)
	q := makeQuery("refresh.example.com.", dns.TypeA)
	h.HandleQuery(context.Background(), q)

	release := holdSlots(t, h, 1)
	defer release()
	h.refreshFunc(time.Second)(makeQuery("refresh.example.com.", dns.TypeA))
	if up.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1 (the refresh must not start)", up.calls.Load())
	}
	if got := h.stats.RefreshCount(stats.RefreshSkipped); got != 1 {
		t.Errorf("skipped refreshes = %d, want 1", got)
	}
	if e, _ := c.Get(q); e == nil || e.FailedWithin(time.Minute) {
		t.Errorf("entry after a turned-away refresh: %+v, want it kept with no failure", e)
	}

	// A turned-away whitelist query stores nothing either.
	if a := h.gate.queryWhitelist(context.Background(), q); !errors.Is(a.err, errTurnedAway) || a.outcome != stats.RefreshSkipped || a.cached {
		t.Errorf("turned-away whitelist query: %+v, want skipped", a)
	}
	if e, _ := c.Get(q); e == nil || e.FailedWithin(time.Minute) {
		t.Errorf("entry after a turned-away whitelist query: %+v, want it kept with no failure", e)
	}
}

// 0 means no limit.
func TestLookupLimit_ZeroIsUnlimited(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, limitConfig(0), up)
	if h.gate.slots != nil {
		t.Fatal("a limit of 0 must not create slots")
	}
	const n = 40
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.HandleQuery(context.Background(), makeQuery(strings.Repeat("a", i+1)+".example.com.", dns.TypeA))
		}()
	}
	waitFor(t, "every lookup in flight", func() bool { return up.calls.Load() == n })
	close(up.release)
	wg.Wait()
	rep := limitReport(h)
	if rep.Upstream.TurnedAway != 0 || rep.Upstream.PeakInFlight != n {
		t.Errorf("turned away %d, peak %d; want 0 and %d", rep.Upstream.TurnedAway, rep.Upstream.PeakInFlight, n)
	}
}

// The turned-away warning is logged at most once per interval, with the
// number turned away since the previous one.
func TestLookupLimit_WarningIsRateLimited(t *testing.T) {
	var buf bytes.Buffer
	logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "info", Synchronous: true}, "test")
	g := &upstreamGate{logger: logger}
	g.setLimit(1)
	if !g.acquire() {
		t.Fatal("first slot not available")
	}
	for range 5 {
		if g.acquire() {
			t.Fatal("slot taken over the limit")
		}
	}
	if n := strings.Count(buf.String(), "lookup limit reached"); n != 1 {
		t.Fatalf("%d warnings, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "max_concurrent_lookups = 1") || !strings.Contains(buf.String(), ": 1 new lookups") {
		t.Errorf("warning text: %s", buf.String())
	}

	// After the interval, the next warning counts the four held back plus
	// the new one.
	g.turned.last.Store(time.Now().Add(-rateNoteEvery - time.Second).UnixNano())
	buf.Reset()
	g.acquire()
	if !strings.Contains(buf.String(), ": 5 new lookups") {
		t.Errorf("second warning: %q, want 5 turned away since the first", buf.String())
	}

	// No logger: counted, silent.
	silent := &upstreamGate{}
	silent.setLimit(1)
	silent.acquire()
	if silent.acquire() {
		t.Fatal("slot taken over the limit")
	}
}

// In JSON mode a turned-away SERVFAIL is logged as a query event marked
// turned_away.
func TestLookupLimit_JSONEvent(t *testing.T) {
	var buf bytes.Buffer
	logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "json", Synchronous: true}, "test")
	up := newGatedClient("up")
	close(up.release)
	h, _ := buildTestHandler(limitConfig(1), nil, logger, []upstream.Client{up}, nil)
	release := holdSlots(t, h, 1)
	defer release()
	buf.Reset()

	h.HandleQuery(context.Background(), makeQuery("json.example.com.", dns.TypeA))
	var found bool
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var ev struct {
			Type string `json:"type"`
			DNS  struct {
				Decision *logging.DecisionInfo `json:"decision"`
			} `json:"dns"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil || ev.DNS.Decision == nil {
			continue
		}
		if ev.DNS.Decision.TurnedAway && ev.DNS.Decision.RCode == "SERVFAIL" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no turned_away SERVFAIL event in:\n%s", buf.String())
	}
}
