// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// gatedClient answers every query with makeNormalResp (or an EDE 15 block
// when blocked), but only once release is closed, so a test can line up
// concurrent identical queries before any of them gets its answer.
type gatedClient struct {
	name    string
	release chan struct{}
	blocked bool
	calls   atomic.Int32
}

func (g *gatedClient) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	g.calls.Add(1)
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if g.blocked {
		return makeBlockedRespWithEDE(msg, "blocked"), nil
	}
	return makeNormalResp(msg), nil
}

func (g *gatedClient) String() string { return g.name }
func (g *gatedClient) Close()         {}

func newGatedClient(name string) *gatedClient {
	return &gatedClient{name: name, release: make(chan struct{})}
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func quietLogger() *logging.Logger {
	cfg := logging.DefaultConfig()
	cfg.StdoutMode = "off"
	return logging.NewStdoutOnly(cfg, "test")
}

// inFlight reports how many keys have a run in progress.
func (g *flightGroup[T]) inFlight() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.calls)
}

// waiting reports how many callers are waiting for key's run in progress.
func (g *flightGroup[T]) waiting(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if f, ok := g.calls[key]; ok {
		return f.dups
	}
	return 0
}

func TestFlightGroupRunsOncePerKey(t *testing.T) {
	var g flightGroup[int]
	var runs, shares atomic.Int32
	share := func(int) { shares.Add(1) }
	release := make(chan struct{})
	const n = 20

	var wg sync.WaitGroup
	results := make([]int, n)
	sharedCount := atomic.Int32{}
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, shared, _ := g.do("k", func() int {
				runs.Add(1)
				<-release
				return 42
			}, share)
			results[i] = v
			if shared {
				sharedCount.Add(1)
			}
		}()
	}
	waitFor(t, "waiters", func() bool { return g.waiting("k") == n-1 })
	close(release)
	wg.Wait()

	if runs.Load() != 1 || shares.Load() != 1 {
		t.Fatalf("fn ran %d times, share %d times; want 1 each", runs.Load(), shares.Load())
	}
	if sharedCount.Load() != n-1 {
		t.Fatalf("shared=%d, want %d", sharedCount.Load(), n-1)
	}
	for i, v := range results {
		if v != 42 {
			t.Fatalf("caller %d got %d", i, v)
		}
	}
	if g.inFlight() != 0 {
		t.Fatalf("key still in flight after the run")
	}
	// The key is forgotten: the next call runs again, and with nobody
	// joining it, share is skipped.
	if _, shared, joined := g.do("k", func() int { return 1 }, share); shared || joined {
		t.Fatal("a call after the run finished was shared")
	}
	if shares.Load() != 1 {
		t.Fatal("share ran for a run nobody joined")
	}
}

func TestFlightGroupPanicReleasesWaiters(t *testing.T) {
	var g flightGroup[*int]
	release := make(chan struct{})
	waiterDone := make(chan *int)
	go func() {
		defer func() { _ = recover() }()
		g.do("k", func() *int { <-release; panic("boom") }, func(*int) { t.Error("share after a panic") })
	}()
	waitFor(t, "run start", func() bool { return g.inFlight() == 1 })
	go func() {
		v, _, _ := g.do("k", func() *int { t.Error("waiter ran fn"); return nil }, nil)
		waiterDone <- v
	}()
	waitFor(t, "waiter", func() bool { return g.waiting("k") == 1 })
	close(release)
	select {
	case v := <-waiterDone:
		if v != nil {
			t.Fatalf("waiter got %v, want the zero value", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter not released after the run panicked")
	}
}

// sharedTestHandler builds a handler on gated upstreams with the cache on.
func sharedTestHandler(t *testing.T, cfg *config.Config, clients ...*gatedClient) (*Handler, *cache.Cache) {
	t.Helper()
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	cfg.Cache.Enabled = true
	ups := make([]upstream.Client, len(clients))
	for i, c := range clients {
		ups[i] = c
	}
	c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, 0)
	return buildTestHandler(cfg, c, quietLogger(), ups, nil)
}

// TestSharedMissMakesOneUpstreamLookup sends identical queries for an
// uncached name at once: the upstreams must be asked once, every client must
// get a complete answer of its own (its ID and question spelling), and the
// answer must be cached once. Run with -race: the clients adjust and pack
// their replies concurrently.
func TestSharedMissMakesOneUpstreamLookup(t *testing.T) {
	up1, up2 := newGatedClient("up-1"), newGatedClient("up-2")
	h, c := sharedTestHandler(t, nil, up1, up2)

	const n = 10
	names := []string{"shared.example.com.", "SHARED.example.com.", "Shared.Example.Com."}
	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = makeQuery(names[i%len(names)], dns.TypeA)
		queries[i].ID = uint16(1000 + i)
	}
	key := h.gate.key(queries[0])

	var wg sync.WaitGroup
	resps := make([]*dns.Msg, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := h.HandleQuery(context.Background(), queries[i])
			h.prepareClientResponse(queries[i], resp, edns.TransportUDP)
			if err := resp.Pack(); err != nil {
				t.Errorf("pack reply %d: %v", i, err)
			}
			resps[i] = resp
		}()
	}
	waitFor(t, "all queries to line up", func() bool { return h.gate.fanOuts.waiting(key) == n-1 })
	close(up1.release)
	close(up2.release)
	wg.Wait()

	if up1.calls.Load() != 1 || up2.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, %d; want 1 each", up1.calls.Load(), up2.calls.Load())
	}
	for i, resp := range resps {
		if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("reply %d: %v", i, resp)
		}
		if resp.ID != queries[i].ID {
			t.Errorf("reply %d: ID %d, want %d", i, resp.ID, queries[i].ID)
		}
		if got, want := resp.Question[0].Header().Name, queries[i].Question[0].Header().Name; got != want {
			t.Errorf("reply %d: question %q, want %q", i, got, want)
		}
	}
	if got := c.Stats().Inserted; got != 1 {
		t.Errorf("cache inserts = %d, want 1 (only the first asker caches)", got)
	}

	rep := stats.NewReporter(h.stats, stats.Sources{Upstreams: h.resolver.Stats}).Build("test")
	if rep.Upstream.FanOuts != 1 || rep.Upstream.Shared != n-1 {
		t.Errorf("fan-outs=%d shared=%d, want 1 and %d", rep.Upstream.FanOuts, rep.Upstream.Shared, n-1)
	}
	if want := uint64((n - 1) * 2); rep.Upstream.Saved != want {
		t.Errorf("saved=%d, want %d", rep.Upstream.Saved, want)
	}
	if rep.Upstream.QueriesSent != 2 {
		t.Errorf("queries sent=%d, want 2", rep.Upstream.QueriesSent)
	}
	if rep.Queries.ByAnswer.Upstream != n {
		t.Errorf("upstream answers=%d, want %d", rep.Queries.ByAnswer.Upstream, n)
	}
	if rep.Queries.ByProtocol["udp"] != n {
		t.Errorf("udp replies=%d, want %d", rep.Queries.ByProtocol["udp"], n)
	}
}

// TestSharedBlockedMiss: a block found by a shared lookup reaches every
// waiter as its own blocked reply.
func TestSharedBlockedMiss(t *testing.T) {
	up := newGatedClient("up")
	up.blocked = true
	cfg := config.DefaultConfig()
	cfg.Blocking.EDECode = 15 // so a block can be told from an answer
	h, c := sharedTestHandler(t, cfg, up)

	const n = 4
	var wg sync.WaitGroup
	resps := make([]*dns.Msg, n)
	q0 := makeQuery("ads.example.com.", dns.TypeA)
	key := h.gate.key(q0)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := makeQuery("ads.example.com.", dns.TypeA)
			q.ID = uint16(500 + i)
			resps[i] = h.HandleQuery(context.Background(), q)
		}()
	}
	waitFor(t, "queries to line up", func() bool { return h.gate.fanOuts.waiting(key) == n-1 })
	close(up.release)
	wg.Wait()

	if up.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", up.calls.Load())
	}
	for i, resp := range resps {
		if resp.ID != uint16(500+i) || !hasEDEBlocked(resp) {
			t.Errorf("reply %d: ID %d, blocked EDE %v", i, resp.ID, hasEDEBlocked(resp))
		}
	}
	// One for the A lookup, one for the block of the name
	// (blocking.block_all_types).
	if got := c.Stats().Inserted; got != 2 {
		t.Errorf("cache inserts = %d, want 2", got)
	}
}

// TestSharingNeedsTheSameQuestion: different types, names or forwarded NSID
// requests each get their own lookup.
func TestSharingNeedsTheSameQuestion(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Privacy.NSID.Mode = "forward"
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, cfg, up)

	nsid := makeQuery("a.example.com.", dns.TypeA)
	nsid.Pseudo = append(nsid.Pseudo, &dns.NSID{})
	queries := []*dns.Msg{
		makeQuery("a.example.com.", dns.TypeA),
		makeQuery("a.example.com.", dns.TypeAAAA),
		makeQuery("b.example.com.", dns.TypeA),
		nsid,
	}
	var wg sync.WaitGroup
	for _, q := range queries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.HandleQuery(context.Background(), q)
		}()
	}
	waitFor(t, "lookups", func() bool { return up.calls.Load() == int32(len(queries)) })
	close(up.release)
	wg.Wait()
	if h.gate.fanOuts.inFlight() != 0 {
		t.Fatal("lookups still in flight")
	}
}

// TestRefreshJoinsClientLookup: a background refresh for a name a client
// is already looking up waits for that lookup instead of repeating it.
func TestRefreshJoinsClientLookup(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, nil, up)
	refresh := h.refreshFunc(2 * time.Second)

	q := makeQuery("refresh.example.com.", dns.TypeA)
	key := h.gate.key(q)
	clientDone := make(chan *dns.Msg)
	go func() { clientDone <- h.HandleQuery(context.Background(), q) }()
	waitFor(t, "client lookup", func() bool { return h.gate.fanOuts.inFlight() == 1 })

	refreshDone := make(chan struct{})
	go func() {
		refresh(makeQuery("refresh.example.com.", dns.TypeA))
		close(refreshDone)
	}()
	waitFor(t, "refresh to join", func() bool { return h.gate.fanOuts.waiting(key) == 1 })
	close(up.release)
	<-refreshDone
	if resp := <-clientDone; resp == nil || len(resp.Answer) != 1 {
		t.Fatalf("client reply: %v", resp)
	}
	if up.calls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", up.calls.Load())
	}
	if got := h.stats.RefreshCount(stats.RefreshShared); got != 1 {
		t.Fatalf("shared refreshes = %d, want 1", got)
	}
	// The refresh is counted once, as a shared refresh: "lookups shared"
	// counts client misses only. Its upstream query was still saved.
	rep := stats.NewReporter(h.stats, stats.Sources{}).Build("test")
	if rep.Upstream.Shared != 0 || rep.Upstream.Saved != 1 {
		t.Errorf("lookups shared %d, saved %d; want 0 and 1", rep.Upstream.Shared, rep.Upstream.Saved)
	}
}

// TestSharedWhitelistQuery: identical whitelisted misses share one
// whitelist resolver query, and every client gets its own ID and question
// spelling back (RFC 1035 s7.3; a DNS 0x20 client checks the case).
func TestSharedWhitelistQuery(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Cache.MinTTL = 1
	cfg.Whitelist = config.WhitelistConfig{Enabled: true}
	wlClient := newGatedClient("whitelist-resolver")
	wl := upstream.NewWhitelistResolverFromClient(wlClient, &cfg.Whitelist, testDomainList(t, []string{"*.allowed.example"}))
	up := newGatedClient("up")
	close(up.release)
	resolver := upstream.NewResolverFromClients([]upstream.Client{up}, 2*time.Second, quietLogger())
	c := cache.New(100, 3600, 1, 0)
	h := NewHandler(resolver, wl, nil, c, quietLogger(), cfg)

	const n = 5
	names := []string{"www.allowed.example.", "WWW.allowed.example.", "wWw.AlLoWeD.eXaMpLe."}
	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = makeQuery(names[i%len(names)], dns.TypeA)
		queries[i].ID = uint16(700 + i)
	}
	key := "wl/" + h.gate.key(queries[0])
	var wg sync.WaitGroup
	resps := make([]*dns.Msg, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resps[i] = h.HandleQuery(context.Background(), queries[i])
		}()
	}
	waitFor(t, "whitelist queries to line up", func() bool { return h.gate.whitelist.waiting(key) == n-1 })
	close(wlClient.release)
	wg.Wait()

	if wlClient.calls.Load() != 1 {
		t.Fatalf("whitelist resolver calls = %d, want 1", wlClient.calls.Load())
	}
	if up.calls.Load() != 0 {
		t.Fatalf("blocking upstream asked %d times for a whitelisted name", up.calls.Load())
	}
	for i, resp := range resps {
		if resp.ID != uint16(700+i) || len(resp.Answer) != 1 {
			t.Errorf("reply %d: ID %d, %d answers", i, resp.ID, len(resp.Answer))
		}
		if got, want := resp.Question[0].Header().Name, queries[i].Question[0].Header().Name; got != want {
			t.Errorf("reply %d: question %q, want %q", i, got, want)
		}
	}
	if got := c.Stats().Inserted; got != 1 {
		t.Errorf("cache inserts = %d, want 1", got)
	}
}

// TestQueryOutcomesCounted checks the statistics of a miss followed by a
// hit, and a rejected query.
func TestQueryOutcomesCounted(t *testing.T) {
	up := newGatedClient("up")
	close(up.release)
	h, c := sharedTestHandler(t, nil, up)

	q := makeQuery("count.example.com.", dns.TypeA)
	h.HandleQuery(context.Background(), q)
	h.HandleQuery(context.Background(), q)
	bad := makeQuery("count.example.com.", dns.TypeA)
	bad.Opcode = dns.OpcodeStatus
	h.HandleQuery(context.Background(), bad)

	rep := stats.NewReporter(h.stats, stats.Sources{
		Cache: func() stats.CacheInfo {
			return stats.CacheInfo{Enabled: true, Entries: c.Len(), MaxEntries: 100}
		},
	}).Build("test")
	if rep.Queries.Total != 3 {
		t.Fatalf("total=%d, want 3", rep.Queries.Total)
	}
	if rep.Cache.Hits != 1 || rep.Cache.Misses != 1 || rep.Cache.HitRatioPct != 50 {
		t.Errorf("hits=%d misses=%d ratio=%v", rep.Cache.Hits, rep.Cache.Misses, rep.Cache.HitRatioPct)
	}
	if rep.Queries.ByAnswer.Rejected != 1 || rep.Queries.ByRcode["NOTIMP"] != 1 {
		t.Errorf("rejected=%d NOTIMP=%d", rep.Queries.ByAnswer.Rejected, rep.Queries.ByRcode["NOTIMP"])
	}
	if rep.Upstream.Saved != 1 {
		t.Errorf("saved=%d, want 1 (one hit, one upstream)", rep.Upstream.Saved)
	}
	text := strings.Join(stats.Lines(rep), "\n")
	if !strings.Contains(text, "hit ratio 50.0% (1 hits, 1 misses)") {
		t.Errorf("text report missing hit ratio:\n%s", text)
	}
}

// key returns query's sharing key (see upstreamGate.keys).
func (g *upstreamGate) key(query *dns.Msg) string {
	_, k := g.keys(query)
	return k
}

// TestSharedLookupStoredBeforeHandedOver: a lookup stores its own result in
// the cache before any caller gets it, so a caller that joined it finds the
// entry there as soon as it has its answer. Only the caller that ran it
// reports it as cached.
func TestSharedLookupStoredBeforeHandedOver(t *testing.T) {
	up := newGatedClient("up")
	h, c := sharedTestHandler(t, nil, up)
	q := makeQuery("stored.example.com.", dns.TypeA)
	key := h.gate.key(q)

	leader := make(chan fanOut, 1)
	go func() { leader <- h.gate.resolve(context.Background(), q) }()
	waitFor(t, "the lookup", func() bool { return h.gate.fanOuts.inFlight() == 1 })
	joined := make(chan fanOut, 1)
	go func() {
		o := h.gate.resolve(context.Background(), makeQuery("STORED.example.com.", dns.TypeA))
		if e, _ := c.Get(q); e == nil {
			t.Error("entry not stored when the joining caller got its answer")
		}
		joined <- o
	}()
	waitFor(t, "the second caller to join", func() bool { return h.gate.fanOuts.waiting(key) == 1 })
	close(up.release)

	l, j := <-leader, <-joined
	if l.shared || !l.cached || l.outcome != stats.RefreshUpdated {
		t.Errorf("leader: shared=%v cached=%v outcome=%v; want false, true, updated", l.shared, l.cached, l.outcome)
	}
	if !j.shared || j.cached || j.res == nil || j.res.BestResponse == nil {
		t.Errorf("joined: shared=%v cached=%v; want true, false, with its own answer", j.shared, j.cached)
	}
	if l.res.BestResponse == j.res.BestResponse {
		t.Error("callers share one answer message")
	}
	if got := c.Stats().Inserted; got != 1 {
		t.Errorf("cache inserts = %d, want 1", got)
	}
}

// TestClientJoinsRefreshLookup: a client miss that joins a background
// refresh's lookup gets the answer, and the refresh's lookup stores it.
func TestClientJoinsRefreshLookup(t *testing.T) {
	up := newGatedClient("up")
	h, c := sharedTestHandler(t, nil, up)
	refresh := h.refreshFunc(2 * time.Second)
	q := makeQuery("joinrefresh.example.com.", dns.TypeA)
	key := h.gate.key(q)

	refreshDone := make(chan struct{})
	go func() {
		refresh(makeQuery("joinrefresh.example.com.", dns.TypeA))
		close(refreshDone)
	}()
	waitFor(t, "the refresh lookup", func() bool { return h.gate.fanOuts.inFlight() == 1 })
	clientDone := make(chan *dns.Msg, 1)
	go func() { clientDone <- h.HandleQuery(context.Background(), q) }()
	waitFor(t, "the client to join", func() bool { return h.gate.fanOuts.waiting(key) == 1 })
	close(up.release)
	<-refreshDone
	if resp := <-clientDone; resp == nil || len(resp.Answer) != 1 || resp.ID != q.ID {
		t.Fatalf("client reply: %v", resp)
	}
	if e, _ := c.Get(q); e == nil {
		t.Fatal("the refresh's lookup did not store its answer")
	}
	if got := h.stats.RefreshCount(stats.RefreshUpdated); got != 1 {
		t.Errorf("updated refreshes = %d, want 1", got)
	}
	if up.calls.Load() != 1 || c.Stats().Inserted != 1 {
		t.Errorf("upstream calls %d, inserts %d; want 1 and 1", up.calls.Load(), c.Stats().Inserted)
	}
}

// shareGroups sends queries at once and checks they made exactly wantLookups
// upstream lookups, then that joiner, sent while those lookups are still in
// flight, joins one of them instead of starting its own. It shows two
// queries get separate lookups when they differ in a way that changes the
// answer, without depending on how the sharing key is spelled.
func shareGroups(t *testing.T, h *Handler, up *gatedClient, queries []*dns.Msg, wantLookups int32, joiner *dns.Msg) {
	t.Helper()
	var wg sync.WaitGroup
	send := func(q *dns.Msg) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp := h.HandleQuery(context.Background(), q); resp == nil || resp.ID != q.ID {
				t.Errorf("reply %v for query ID %d", resp, q.ID)
			}
		}()
	}
	for _, q := range queries {
		send(q)
	}
	waitFor(t, "a lookup per distinct query", func() bool { return up.calls.Load() == wantLookups })
	key := h.gate.key(joiner)
	send(joiner)
	waitFor(t, "the identical query to join", func() bool { return h.gate.fanOuts.waiting(key) == 1 })
	close(up.release)
	wg.Wait()
	if got := up.calls.Load(); got != wantLookups {
		t.Errorf("upstream lookups = %d, want %d", got, wantLookups)
	}
}

// TestSharingSplitsOnCheckingDisabled: a CD=1 query may get data a
// validating upstream would refuse, which RFC 4035 s4.7 forbids serving to a
// CD=0 query, so the two never share a lookup. A second CD=0 query does.
func TestSharingSplitsOnCheckingDisabled(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, nil, up)

	plain := makeQuery("cd.example.com.", dns.TypeA)
	cd := makeQuery("cd.example.com.", dns.TypeA)
	cd.CheckingDisabled = true
	again := makeQuery("cd.example.com.", dns.TypeA)
	plain.ID, cd.ID, again.ID = 1, 2, 3

	shareGroups(t, h, up, []*dns.Msg{plain, cd}, 2, again)
}

// withSubnet returns an A query for name carrying an ECS option for the /24
// of addr.
func withSubnet(name, addr string, id uint16) *dns.Msg {
	q := makeQuery(name, dns.TypeA)
	q.ID = id
	q.UDPSize = 1232
	q.Pseudo = append(q.Pseudo, &dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr(addr)})
	return q
}

// TestSharingSplitsOnForwardedSubnet: in ECS forward mode the upstream
// tailors its answer to the client's subnet (RFC 7871 s7.3), so clients in
// different subnets never share a lookup; a second client in the same
// subnet does. The subnets are public: a private or documentation subnet is
// never forwarded, so it would rightly share.
func TestSharingSplitsOnForwardedSubnet(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Privacy.ECS.Mode = "forward"
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, cfg, up)

	shareGroups(t, h, up, []*dns.Msg{
		withSubnet("geo.example.com.", "8.8.4.0", 1),
		withSubnet("geo.example.com.", "1.2.3.0", 2),
	}, 2, withSubnet("geo.example.com.", "8.8.4.0", 3))
}

// TestSharingIgnoresStrippedSubnet: when ECS is not forwarded (the default,
// strip) the upstream never sees the subnet, so clients in different
// subnets ask the same question and share one lookup.
func TestSharingIgnoresStrippedSubnet(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, nil, up)

	shareGroups(t, h, up, []*dns.Msg{
		withSubnet("geo.example.com.", "8.8.4.0", 1),
	}, 1, withSubnet("geo.example.com.", "1.2.3.0", 2))
}
