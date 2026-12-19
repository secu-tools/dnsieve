// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/domainlist"
	"github.com/secu-tools/dnsieve/internal/stats"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// filterClient is a filtering upstream: while blocking it answers every
// query with an empty reply and EDE 15 (a default block signal), else with
// makeNormalResp. When gate is set, it waits for it to close first. It
// counts its queries per record type.
type filterClient struct {
	blocking atomic.Bool
	gate     chan struct{}
	mu       sync.Mutex
	calls    map[uint16]int
}

func (f *filterClient) Query(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[uint16]int{}
	}
	f.calls[dns.RRToType(q.Question[0])]++
	gate := f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.blocking.Load() {
		resp := dnsmsg.NewReply(q)
		resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorBlocked})
		return resp, nil
	}
	return makeNormalResp(q), nil
}

func (f *filterClient) String() string { return "filter" }
func (f *filterClient) Close()         {}

func (f *filterClient) count(t uint16) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[t]
}

func (f *filterClient) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

// blockNameHandler builds a handler with one filtering upstream, named
// "Filter", and EDE 15 on blocked replies so they can be told apart.
func blockNameHandler(t *testing.T, cfg *config.Config, up *filterClient) (*Handler, *cache.Cache) {
	t.Helper()
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	cfg.Blocking.EDECode = 15
	c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, 0)
	return buildTestHandler(cfg, c, quietLogger(), []upstream.Client{up}, []upstream.UpstreamOptions{{Name: "Filter"}})
}

func ask(h *Handler, name string, qtype uint16) *dns.Msg {
	return h.HandleQuery(context.Background(), makeQuery(name, qtype))
}

// One blocked lookup blocks every record type of the name, each with the
// reply of its own type, without asking the upstreams again.
func TestBlockAllTypes_OtherTypesFromCache(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, _ := blockNameHandler(t, nil, up)

	if r := ask(h, "ads.example.com.", dns.TypeA); !isBlockedA(r) {
		t.Fatalf("A not blocked: %v", r)
	}
	up.blocking.Store(false) // the upstream would now answer: it must not be asked

	aaaa := ask(h, "ADS.example.com.", dns.TypeAAAA)
	if !isBlockedAAAA(aaaa) {
		t.Fatalf("AAAA answer %v, want ::", aaaa.Answer)
	}
	if aaaa.Question[0].Header().Name != "ADS.example.com." {
		t.Errorf("question %q: the client's spelling must be echoed", aaaa.Question[0].Header().Name)
	}
	for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeMX, dns.TypeTXT} {
		r := ask(h, "ads.example.com.", qt)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
			t.Errorf("%s: rcode=%d answer=%v ns=%v, want NODATA with a SOA", dns.TypeToString[qt], r.Rcode, r.Answer, r.Ns)
		}
		if text := blockEDEText(r); !testutil.HasEDEBlocked(r) || !strings.Contains(text, "Filter") {
			t.Errorf("%s: EDE %q, want the blocking upstream's name", dns.TypeToString[qt], text)
		}
	}
	if n := up.total(); n != 1 {
		t.Errorf("upstream queries = %d, want 1 (the A lookup)", n)
	}

	rep := report(h)
	if got := rep.Queries.ByAnswer.BlockedName; got != 4 {
		t.Errorf("blocked_name = %d, want 4", got)
	}
	if rep.Queries.Blocked != 5 {
		t.Errorf("blocked = %d, want 5", rep.Queries.Blocked)
	}
	if want := uint64(4); rep.Upstream.Saved != want {
		t.Errorf("saved = %d, want %d", rep.Upstream.Saved, want)
	}
}

// isBlockedA and isBlockedAAAA report a null-mode block: one 0.0.0.0 or ::
// answer.
func isBlockedA(r *dns.Msg) bool {
	if len(r.Answer) != 1 {
		return false
	}
	a, ok := r.Answer[0].(*dns.A)
	return ok && a.Addr.IsUnspecified()
}

func isBlockedAAAA(r *dns.Msg) bool {
	if len(r.Answer) != 1 {
		return false
	}
	a, ok := r.Answer[0].(*dns.AAAA)
	return ok && a.Addr.IsUnspecified()
}

// The type that made the block is answered from its own entry, so it can
// still be refreshed (cache.renew_percent).
func TestBlockAllTypes_SameTypeUsesItsOwnEntry(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, _ := blockNameHandler(t, nil, up)
	ask(h, "ads.example.com.", dns.TypeA)
	if r := ask(h, "ads.example.com.", dns.TypeA); !isBlockedA(r) {
		t.Fatalf("A not blocked: %v", r)
	}
	rep := report(h)
	if rep.Queries.ByAnswer.BlockedCache != 1 || rep.Queries.ByAnswer.BlockedName != 0 {
		t.Errorf("blocked_cache=%d blocked_name=%d, want 1 and 0", rep.Queries.ByAnswer.BlockedCache, rep.Queries.ByAnswer.BlockedName)
	}
}

// The block of the name is kept apart by the CD bit, like every cache
// entry: a CD=0 block neither answers nor is lifted by CD=1 lookups.
func TestBlockAllTypes_KeptApartByCD(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, _ := blockNameHandler(t, nil, up)
	ask(h, "ads.example.com.", dns.TypeA)
	up.blocking.Store(false)
	cdAAAA := makeQuery("ads.example.com.", dns.TypeAAAA)
	cdAAAA.CheckingDisabled = true
	if r := h.HandleQuery(context.Background(), cdAAAA); isBlockedAAAA(r) || up.count(dns.TypeAAAA) != 1 {
		t.Errorf("CD=1 AAAA: %v, AAAA upstream queries %d; want an upstream answer", r.Answer, up.count(dns.TypeAAAA))
	}
	cdA := makeQuery("ads.example.com.", dns.TypeA)
	cdA.CheckingDisabled = true
	if r := h.HandleQuery(context.Background(), cdA); isBlockedA(r) {
		t.Errorf("CD=1 A: %v, want an upstream answer", r.Answer)
	}
	// The allowed CD=1 A did not lift the CD=0 block.
	if r := ask(h, "ads.example.com.", dns.TypeAAAA); !isBlockedAAAA(r) || up.count(dns.TypeAAAA) != 1 {
		t.Errorf("CD=0 AAAA: %v, AAAA upstream queries %d; want the block, 1", r.Answer, up.count(dns.TypeAAAA))
	}
}

// A block made by CD=1 lookups answers the name's other types for CD=1
// lookups.
func TestBlockAllTypes_CDBlocksCD(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, _ := blockNameHandler(t, nil, up)
	cd := func(qtype uint16) *dns.Msg {
		q := makeQuery("ads.example.com.", qtype)
		q.CheckingDisabled = true
		return q
	}
	h.HandleQuery(context.Background(), cd(dns.TypeA))
	if r := h.HandleQuery(context.Background(), cd(dns.TypeAAAA)); !isBlockedAAAA(r) || up.total() != 1 {
		t.Errorf("CD=1 AAAA: %v, upstream queries %d; want the block, 1", r.Answer, up.total())
	}
}

func TestBlockAllTypes_Off(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	cfg := config.DefaultConfig()
	cfg.Blocking.AllTypes = false
	h, c := blockNameHandler(t, cfg, up)
	ask(h, "ads.example.com.", dns.TypeA)
	ask(h, "ads.example.com.", dns.TypeAAAA)
	if up.count(dns.TypeAAAA) != 1 {
		t.Errorf("AAAA upstream queries = %d, want 1", up.count(dns.TypeAAAA))
	}
	if c.Len() != 2 {
		t.Errorf("cache entries = %d, want 2 (no block of the name)", c.Len())
	}
}

// The cache off means no block of the name either.
func TestBlockAllTypes_NeedsTheCache(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false
	h, c := blockNameHandler(t, cfg, up)
	ask(h, "ads.example.com.", dns.TypeA)
	ask(h, "ads.example.com.", dns.TypeAAAA)
	if up.total() != 2 || c.Len() != 0 {
		t.Errorf("upstream queries=%d entries=%d, want 2 and 0", up.total(), c.Len())
	}
}

// The client TTL of a reply built from the block of the name is capped at
// the time the block has left, as a cached blocked reply's is.
func TestBlockAllTypes_TTLCappedAtTimeLeft(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	cfg := config.DefaultConfig()
	cfg.Cache.BlockedTTL = 120
	cfg.Cache.ClientBlockedTTL = 86400
	h, _ := blockNameHandler(t, cfg, up)
	ask(h, "ads.example.com.", dns.TypeA)
	r := ask(h, "ads.example.com.", dns.TypeAAAA)
	if len(r.Answer) != 1 || r.Answer[0].Header().TTL > 120 {
		t.Errorf("AAAA answer %v, want a TTL of at most 120", r.Answer)
	}
}

// When the type that made the block is answered by every upstream, not
// blocked, the block of the name is lifted.
func TestBlockAllTypes_LiftedWhenTheTypeIsAnswered(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, c := blockNameHandler(t, nil, up)
	ask(h, "ads.example.com.", dns.TypeA)
	up.blocking.Store(false)
	// What a background refresh of the A entry does.
	if o := h.gate.resolve(context.Background(), makeQuery("ads.example.com.", dns.TypeA)); o.res.Blocked {
		t.Fatal("the refresh is still blocked")
	}
	if c.BlockedName(makeQuery("ads.example.com.", dns.TypeAAAA)) != nil {
		t.Fatal("the block of the name must be lifted")
	}
	if r := ask(h, "ads.example.com.", dns.TypeAAAA); len(r.Answer) != 1 || up.count(dns.TypeAAAA) != 1 {
		t.Errorf("AAAA: answer %v, upstream queries %d; want an upstream answer", r.Answer, up.count(dns.TypeAAAA))
	}
}

// An answer for another type does not lift the block: it applies to the
// whole name, whatever the upstreams say of other types.
func TestBlockAllTypes_OtherTypeAnswerKeepsTheBlock(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, c := blockNameHandler(t, nil, up)
	ask(h, "ads.example.com.", dns.TypeA)
	up.blocking.Store(false)
	h.gate.resolve(context.Background(), makeQuery("ads.example.com.", dns.TypeTXT))
	if c.BlockedName(makeQuery("ads.example.com.", dns.TypeAAAA)) == nil {
		t.Error("a TXT answer must not lift the block made by A")
	}
}

// A refreshed block of the same type renews the block of the name.
func TestBlockAllTypes_RenewedByARefresh(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, c := blockNameHandler(t, nil, up)
	ask(h, "ads.example.com.", dns.TypeA)
	first := c.BlockedName(makeQuery("ads.example.com.", dns.TypeAAAA)).ExpiresAt
	time.Sleep(10 * time.Millisecond)
	h.gate.resolve(context.Background(), makeQuery("ads.example.com.", dns.TypeA))
	if e := c.BlockedName(makeQuery("ads.example.com.", dns.TypeAAAA)); e == nil || !e.ExpiresAt.After(first) {
		t.Error("the refresh must renew the block of the name")
	}
}

// A whitelist reload that whitelists the name removes its block, as it
// removes the name's other blocked entries.
func TestBlockAllTypes_WhitelistReloadRemovesIt(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, c := blockNameHandler(t, nil, up)
	ask(h, "ads.example.com.", dns.TypeA)
	set, err := domainlist.ParseReader(strings.NewReader("ads.example.com\n"), domainlist.ModeAllow)
	if err != nil {
		t.Fatal(err)
	}
	makeWhitelistInvalidator(c, quietLogger())(set)
	waitFor(t, "the invalidation", func() bool { return c.Len() == 0 })
}

// An answer stores no block of the name.
func TestBlockAllTypes_OnlyUpstreamBlocks(t *testing.T) {
	up := &filterClient{}
	h, c := blockNameHandler(t, nil, up)
	ask(h, "fine.example.com.", dns.TypeA)
	if c.BlockedName(makeQuery("fine.example.com.", dns.TypeAAAA)) != nil {
		t.Error("an answer must not store a block of the name")
	}
}

// -- blocking.wait_for_same_name --

func waitHandler(t *testing.T, wait bool, up *filterClient) *Handler {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Blocking.WaitForSameName = wait
	h, _ := blockNameHandler(t, cfg, up)
	return h
}

// nameInFlight reports whether a fan-out for the name of query is in flight.
func (g *upstreamGate) nameInFlight(query *dns.Msg) bool {
	g.namesMu.Lock()
	defer g.namesMu.Unlock()
	return g.names[g.cache.NameKey(query)] != nil
}

// askAll sends one query per type at once, the first alone until its
// lookup is in flight, and returns the replies.
func askAll(t *testing.T, h *Handler, up *filterClient, name string, types ...uint16) []*dns.Msg {
	t.Helper()
	out := make([]*dns.Msg, len(types))
	var wg sync.WaitGroup
	for i, qt := range types {
		wg.Go(func() { out[i] = ask(h, name, qt) })
		if i == 0 {
			waitFor(t, "the first lookup", func() bool { return up.total() == 1 })
		}
	}
	// Give the others time to reach the upstream, if they would.
	time.Sleep(50 * time.Millisecond)
	close(up.gate)
	wg.Wait()
	return out
}

// Lookups of other types wait for the one in flight and take its block:
// one upstream query for the three a browser sends.
func TestWaitForSameName_BlockedTogether(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	up.blocking.Store(true)
	h := waitHandler(t, true, up)
	replies := askAll(t, h, up, "ads.example.com.", dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS)
	if n := up.total(); n != 1 {
		t.Errorf("upstream queries = %d, want 1", n)
	}
	for i, r := range replies {
		if !testutil.HasEDEBlocked(r) {
			t.Errorf("reply %d not blocked: %v", i, r)
		}
		if r.ID != 0 && r.Question[0].Header().Name != "ads.example.com." {
			t.Errorf("reply %d question %v", i, r.Question)
		}
	}
	if !isBlockedAAAA(replies[1]) {
		t.Errorf("AAAA reply %v, want ::", replies[1].Answer)
	}
	rep := report(h)
	if rep.Queries.ByAnswer.BlockedName != 2 || rep.Queries.ByAnswer.BlockedUpstream != 1 {
		t.Errorf("blocked_name=%d blocked_upstream=%d, want 2 and 1", rep.Queries.ByAnswer.BlockedName, rep.Queries.ByAnswer.BlockedUpstream)
	}
}

// A name that is not blocked: the waiting lookups ask the upstreams after
// the first, and each gets its own answer.
func TestWaitForSameName_AnswerAsksAfter(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	h := waitHandler(t, true, up)
	replies := askAll(t, h, up, "fine.example.com.", dns.TypeA, dns.TypeAAAA)
	if up.count(dns.TypeA) != 1 || up.count(dns.TypeAAAA) != 1 {
		t.Errorf("upstream queries A=%d AAAA=%d, want 1 each", up.count(dns.TypeA), up.count(dns.TypeAAAA))
	}
	for i, r := range replies {
		if testutil.HasEDEBlocked(r) || len(r.Answer) != 1 {
			t.Errorf("reply %d: %v, want an answer", i, r)
		}
	}
}

// Off by default: every type asks the upstreams at once.
func TestWaitForSameName_OffByDefault(t *testing.T) {
	if config.DefaultConfig().Blocking.WaitForSameName {
		t.Fatal("wait_for_same_name must be off by default")
	}
	up := &filterClient{gate: make(chan struct{})}
	up.blocking.Store(true)
	h := waitHandler(t, false, up)
	var wg sync.WaitGroup
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		wg.Go(func() { ask(h, "ads.example.com.", qt) })
	}
	waitFor(t, "both lookups", func() bool { return up.total() == 2 })
	close(up.gate)
	wg.Wait()
}

// The same type joins the lookup in flight (shared), and does not wait
// for it as for another type.
func TestWaitForSameName_SameTypeJoins(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	up.blocking.Store(true)
	h := waitHandler(t, true, up)
	askAll(t, h, up, "ads.example.com.", dns.TypeA, dns.TypeA)
	if n := up.total(); n != 1 {
		t.Errorf("upstream queries = %d, want 1", n)
	}
	rep := report(h)
	if rep.Queries.ByAnswer.BlockedName != 0 || rep.Upstream.Shared != 1 {
		t.Errorf("blocked_name=%d shared=%d, want 0 and 1", rep.Queries.ByAnswer.BlockedName, rep.Upstream.Shared)
	}
}

// A waiting lookup whose client is gone stops waiting.
func TestWaitForSameName_StopsWithTheClient(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	h := waitHandler(t, true, up)
	go ask(h, "ads.example.com.", dns.TypeA)
	q := makeQuery("ads.example.com.", dns.TypeAAAA)
	waitFor(t, "the first lookup", func() bool { return h.gate.nameInFlight(q) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan *upstream.FanOutResult, 1)
	go func() { done <- h.gate.waitForName(ctx, q) }()
	select {
	case f := <-done:
		if f != nil {
			t.Error("a cancelled wait must not return a block")
		}
	case <-time.After(time.Second):
		t.Error("the wait did not end with its context")
	}
	close(up.gate)
}

// The name's entry is forgotten once its lookup ends, so a later lookup
// starts its own, and the map does not grow.
func TestWaitForSameName_Forgotten(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	close(up.gate)
	h := waitHandler(t, true, up)
	for _, name := range []string{"a.example.", "b.example.", "c.example."} {
		ask(h, name, dns.TypeA)
	}
	h.gate.namesMu.Lock()
	n := len(h.gate.names)
	h.gate.namesMu.Unlock()
	if n != 0 {
		t.Errorf("%d names left in flight, want 0", n)
	}
}

// Run with -race: many types and names at once, some blocked.
func TestWaitForSameName_Concurrent(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h := waitHandler(t, true, up)
	var wg sync.WaitGroup
	for i := range 50 {
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
			wg.Go(func() {
				r := ask(h, []string{"x.example.", "y.example.", "z.example."}[i%3], qt)
				if !testutil.HasEDEBlocked(r) {
					t.Errorf("%s not blocked", dns.TypeToString[qt])
				}
			})
		}
	}
	wg.Wait()
	rep := report(h)
	if rep.Queries.Blocked != 150 {
		t.Errorf("blocked = %d, want 150", rep.Queries.Blocked)
	}
}

func report(h *Handler) stats.Report {
	return stats.NewReporter(h.stats, stats.Sources{}).Build("test")
}

// A background refresh never takes the block of another type in flight:
// it asks the upstreams, so its entry is stored (the wait is for clients).
func TestWaitForSameName_NotForRefreshes(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	up.blocking.Store(true)
	h := waitHandler(t, true, up)
	go ask(h, "ads.example.com.", dns.TypeA)
	waitFor(t, "the first lookup", func() bool { return up.total() == 1 })
	done := make(chan fanOut, 1)
	go func() { done <- h.gate.resolve(context.Background(), makeQuery("ads.example.com.", dns.TypeAAAA)) }()
	waitFor(t, "the refresh's own lookup", func() bool { return up.count(dns.TypeAAAA) == 1 })
	close(up.gate)
	if o := <-done; o.byName || !o.cached {
		t.Errorf("byName=%v cached=%v, want its own stored lookup", o.byName, o.cached)
	}
}

// A lookup with another CD bit does not wait: its name block is kept
// apart (cache.Cache.NameKey), so a CD=0 block is not one it may take.
func TestWaitForSameName_OtherCD(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	up.blocking.Store(true)
	h := waitHandler(t, true, up)
	defer close(up.gate)
	go ask(h, "ads.example.com.", dns.TypeA)
	waitFor(t, "the first lookup", func() bool { return h.gate.nameInFlight(makeQuery("ads.example.com.", dns.TypeA)) })
	q := makeQuery("ads.example.com.", dns.TypeAAAA)
	q.CheckingDisabled = true
	done := make(chan *upstream.FanOutResult, 1)
	go func() { done <- h.gate.waitForName(context.Background(), q) }()
	select {
	case res := <-done:
		if res != nil {
			t.Error("a CD=1 lookup must not take a CD=0 block")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a CD=1 lookup waited for a CD=0 one")
	}
}

// A refused lookup of a type filters do not block on (here AXFR) does not
// block the name's other types.
func TestBlockAllTypes_OnlyFilteredTypesBlockTheName(t *testing.T) {
	up := &filterClient{}
	up.blocking.Store(true)
	h, _ := blockNameHandler(t, nil, up)
	ask(h, "example.com.", dns.TypeAXFR)
	up.blocking.Store(false)
	if r := ask(h, "example.com.", dns.TypeA); isBlockedA(r) {
		t.Error("a blocked AXFR must not block A")
	}
	if up.count(dns.TypeA) != 1 {
		t.Errorf("A lookups %d, want 1", up.count(dns.TypeA))
	}
}

// A lookup waiting for a blocked AXFR in flight asks the upstreams itself.
func TestWaitForSameName_OnlyFilteredTypes(t *testing.T) {
	up := &filterClient{gate: make(chan struct{})}
	up.blocking.Store(true)
	h := waitHandler(t, true, up)
	go ask(h, "example.com.", dns.TypeAXFR)
	q := makeQuery("example.com.", dns.TypeA)
	waitFor(t, "the AXFR lookup", func() bool { return h.gate.nameInFlight(q) })
	done := make(chan *upstream.FanOutResult, 1)
	go func() { done <- h.gate.waitForName(context.Background(), q) }()
	close(up.gate)
	if res := <-done; res != nil {
		t.Error("the block of AXFR must not be passed on")
	}
}
