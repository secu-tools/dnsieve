// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// flightGroup lets concurrent callers with the same key share one run of a
// function: the first caller runs it, later callers wait and receive the
// same value. A key is forgotten once its run finishes, so nothing is
// remembered beyond the lookup itself: this is not a cache.
type flightGroup[T any] struct {
	mu    sync.Mutex
	calls map[string]*flight[T]
}

// flight is one run in progress.
type flight[T any] struct {
	done chan struct{}
	val  T
	dups int // callers waiting for this run; read under flightGroup.mu
}

// do runs fn, or waits for the run of fn already in flight for key. shared
// reports whether the value came from another caller's run. When other
// callers waited for this caller's run, share is called on the value before
// they receive it, and joined is true; a run nobody joined skips share. If fn
// panics, waiters receive T's zero value.
func (g *flightGroup[T]) do(key string, fn func() T, share func(T)) (v T, shared, joined bool) {
	g.mu.Lock()
	if f, ok := g.calls[key]; ok {
		f.dups++
		g.mu.Unlock()
		<-f.done
		return f.val, true, true
	}
	if g.calls == nil {
		g.calls = make(map[string]*flight[T])
	}
	f := &flight[T]{done: make(chan struct{})}
	g.calls[key] = f
	g.mu.Unlock()

	ran := false
	defer func() {
		g.mu.Lock()
		delete(g.calls, key) // no caller can join from here on
		joined = f.dups > 0
		g.mu.Unlock()
		if joined && ran {
			share(f.val)
		}
		close(f.done)
	}()
	f.val = fn()
	ran = true
	return f.val, false, false
}

// upstreamGate sends cache misses to the upstreams, letting identical
// concurrent misses share one lookup. Without it, N clients asking for the
// same uncached name at once (a popular entry expiring, a client retrying
// while a slow upstream is still answering, a cold cache after a restart)
// would make N fan-outs to every upstream.
//
// Two queries are identical when they have the same cache key (name, type,
// class, CD bit and, in ECS forward mode, client subnet) and would send the
// same upstream query (see edns.Middleware.UpstreamVariant): the answer one
// gets is then exactly the answer the other would have got.
//
// A lookup stores its own result in the cache (see commitFanOut and
// commitWhitelist) before any caller gets it, so callers never do, whether
// they ran it or joined it, and whatever path asked: a client miss, a
// background refresh, or a lookup that outlived its client's stale answer.
//
// When a lookup is shared, every caller, the one that ran it included,
// receives its own copy of the answer, unpacked from wire bytes packed once
// before it is handed over, so callers can adjust their reply (ID, TTLs,
// EDNS) without touching each other's. The upstream messages in
// FanOutResult.Results are shared and must only be read. A lookup nobody
// joined keeps its answer as it is, with no copy.
//
// The gate also caps the lookups in flight at once (max_concurrent_lookups):
// a lookup that would go over the cap is not started (see acquire).
type upstreamGate struct {
	resolver   *upstream.Resolver
	wlResolver *upstream.WhitelistResolver
	cache      *cache.Cache
	edns       *edns.Middleware
	stats      *stats.Collector
	cfg        *config.Config
	// cacheOn says whether lookups store their results: cache.enabled.
	cacheOn bool
	// nameBlocks and nameWait say whether a block applies to the whole
	// name (blocking.block_all_types) and whether lookups wait for one of
	// another record type of their name (blocking.wait_for_same_name).
	// Both need the cache.
	nameBlocks, nameWait bool
	// timeout bounds a shared whitelist query, which no longer follows the
	// first caller's context (see queryWhitelist). 0 = none.
	timeout time.Duration
	// failures and wlFailures remember the fan-outs and whitelist resolver
	// queries that failed (RFC 9520); nil without the cache.
	failures, wlFailures *cache.Failures
	// logger warns when lookups are turned away; nil = silent.
	logger *logging.Logger

	// slots holds a token per lookup in flight; nil = no limit.
	slots chan struct{}
	// Per-client share (upstream_settings.max_lookups_per_client): once
	// fairAt lookups are in flight, a client already holding clientQuota of
	// them is turned away, so the rest go to other clients. 0 = off.
	fairAt, clientQuota int
	quotaExempt         config.PrefixSet
	perClient           ipCounts
	// active counts lookups in flight, for the peak statistic.
	active atomic.Int64
	// turned rate limits the turned-away warning.
	turned rateNote

	fanOuts   flightGroup[*sharedFanOut]
	whitelist flightGroup[*sharedWhitelist]

	// names holds, per name (cache.Cache.NameKey), the first fan-out in
	// flight for it, which client lookups of the name's other record types
	// wait for (nameWait).
	namesMu sync.Mutex
	names   map[string]*nameFlight
}

// nameFlight is the fan-out in flight for a name, as lookups of its other
// record types see it. done is closed when it ends; blocked is set before
// and only read after.
type nameFlight struct {
	done  chan struct{}
	qtype uint16
	// blocksName: the fan-out's block applies to the whole name.
	blocksName bool
	// blocked is the fan-out's result when it was a block, else nil.
	blocked *upstream.FanOutResult
}

// newUpstreamGate returns the gate for a handler's lookups, with the
// lookup limit set from cfg. c may be nil (no cache: nothing is shared or
// stored).
func newUpstreamGate(resolver *upstream.Resolver, wlResolver *upstream.WhitelistResolver, c *cache.Cache,
	mw *edns.Middleware, st *stats.Collector, cfg *config.Config, logger *logging.Logger) *upstreamGate {
	g := &upstreamGate{
		resolver:   resolver,
		wlResolver: wlResolver,
		cache:      c,
		edns:       mw,
		stats:      st,
		cfg:        cfg,
		cacheOn:    c != nil && cfg.Cache.Enabled,
		nameBlocks: c != nil && cfg.Cache.Enabled && cfg.Blocking.AllTypes,
		nameWait:   c != nil && cfg.Cache.Enabled && cfg.Blocking.WaitForSameName,
		timeout:    time.Duration(cfg.UpstreamSettings.TimeoutMS) * time.Millisecond,
		logger:     logger,
	}
	if g.cacheOn {
		first := time.Duration(cfg.Cache.FailureTTL) * time.Second
		limit := time.Duration(cfg.Cache.StaleRecheck) * time.Second
		g.failures = cache.NewFailures(first, limit)
		g.wlFailures = cache.NewFailures(first, limit)
	}
	g.setLimit(cfg.UpstreamSettings.MaxConcurrentLookups)
	g.setClientQuota(cfg.UpstreamSettings.MaxLookupsPerClient, cfg.UpstreamSettings.LookupQuotaExempt)
	return g
}

// fanOut is one caller's gate.resolve result.
type fanOut struct {
	// res is nil when err is set.
	res *upstream.FanOutResult
	// shared: the lookup was another caller's, joined.
	shared bool
	// cached: this caller's lookup stored its result. Always false when
	// shared, though the lookup's own caller may have stored it.
	cached bool
	// outcome is what the lookup did with the cache, as a background
	// refresh counts it.
	outcome stats.RefreshResult
	// err is errTurnedAway, errRecentFailure or nil.
	err error
	// byName: res is a block of another record type of the name, applied
	// without asking the upstreams (see upstreamGate.waitForName).
	byName bool
}

// whitelistAnswer is one caller's gate.queryWhitelist result; fields as for
// fanOut, but err may also be the resolver's error.
type whitelistAnswer struct {
	resp    *dns.Msg
	shared  bool
	cached  bool
	outcome stats.RefreshResult
	err     error
}

// resolveForClient is gate.resolve for a client query: a client miss that
// joined another lookup counts as a shared lookup in the statistics (a
// background refresh that joins one counts as a shared refresh instead).
// With nameWait, it first waits for a lookup of another record type of the
// name in flight, and is blocked with it (see waitForName).
func (h *Handler) resolveForClient(ctx context.Context, query *dns.Msg) fanOut {
	if h.gate.nameWait {
		if res := h.gate.waitForName(ctx, query); res != nil {
			return fanOut{
				res:     &upstream.FanOutResult{Blocked: true, BlockedBy: res.BlockedBy, BlockedByName: res.BlockedByName},
				outcome: stats.RefreshBlocked,
				byName:  true,
			}
		}
	}
	o := h.gate.resolve(ctx, query)
	if o.shared && o.err == nil {
		h.stats.RecordSharedFanOut(h.resolver.Upstreams())
	}
	return o
}

// queryWhitelistForClient is gate.queryWhitelist for a client query, as
// resolveForClient is gate.resolve.
func (h *Handler) queryWhitelistForClient(ctx context.Context, query *dns.Msg) whitelistAnswer {
	a := h.gate.queryWhitelist(ctx, query)
	if a.shared && !errors.Is(a.err, errTurnedAway) {
		h.stats.RecordSharedWhitelist()
	}
	return a
}

// errTurnedAway reports a lookup not started because max_concurrent_lookups
// lookups were already in flight.
var errTurnedAway = errors.New("upstream lookup limit reached")

// errRecentFailure reports a lookup not started because the same one had just
// failed (cache.failure_ttl).
var errRecentFailure = errors.New("the same lookup just failed")

// setLimit caps the lookups in flight at n; 0 or less = no limit.
func (g *upstreamGate) setLimit(n int) {
	g.slots = nil
	if n > 0 {
		g.slots = make(chan struct{}, n)
	}
}

// setClientQuota sets the per-client share of the lookup slots. It needs a
// lookup limit (setLimit first) and is capped at the fairness threshold,
// which is also where it starts to apply: a single client then never holds
// more than LookupFairnessThreshold percent of the slots (75% by default),
// and the rest stay free for others. Exempt prefixes (forwarders carrying
// many users) are never limited by it.
func (g *upstreamGate) setClientQuota(quota int, exempt []string) {
	g.fairAt, g.clientQuota = 0, 0
	if g.slots == nil || quota <= 0 {
		return
	}
	g.fairAt = max(cap(g.slots)*config.LookupFairnessThreshold/100, 1)
	g.clientQuota = min(quota, g.fairAt)
	g.quotaExempt, _ = config.ParsePrefixList(exempt) // validated at load
}

// quotaClient returns the client whose share a lookup started for ctx
// counts against; ok is false when none does (background refreshes, exempt
// addresses, no share configured).
func (g *upstreamGate) quotaClient(ctx context.Context) (netip.Addr, bool) {
	if g.clientQuota == 0 {
		return netip.Addr{}, false
	}
	meta := ClientMetaFrom(ctx)
	if meta == nil || !meta.Addr.IsValid() || g.quotaExempt.Contains(meta.Addr) {
		return netip.Addr{}, false
	}
	return meta.Addr, true
}

// lease is a lookup slot taken by acquireFor, with the client share it
// counts against, if any.
type lease struct {
	ip      netip.Addr
	counted bool
}

// acquireFor is acquire for a lookup started on behalf of ctx's client: it
// also applies that client's share. A true result must be paired with
// releaseFor.
func (g *upstreamGate) acquireFor(ctx context.Context) (lease, bool) {
	ip, counted := g.quotaClient(ctx)
	if counted {
		limit := 0 // below the fairness threshold any client may start lookups
		if int(g.active.Load()) >= g.fairAt {
			limit = g.clientQuota
		}
		if !g.perClient.take(ip, limit) {
			g.turnAway()
			return lease{}, false
		}
	}
	if !g.acquire() {
		if counted {
			g.perClient.give(ip)
		}
		return lease{}, false
	}
	return lease{ip: ip, counted: counted}, true
}

// releaseFor gives back a slot taken by acquireFor.
func (g *upstreamGate) releaseFor(l lease) {
	g.release()
	if l.counted {
		g.perClient.give(l.ip)
	}
}

// acquire takes a lookup slot. It never waits: false means the limit is
// reached, and the caller turns the lookup away. A true result must be
// paired with release.
func (g *upstreamGate) acquire() bool {
	if g.slots != nil {
		select {
		case g.slots <- struct{}{}:
		default:
			g.turnAway()
			return false
		}
	}
	g.stats.RecordLookupsInFlight(int(g.active.Add(1)))
	return true
}

// release gives back a slot taken by acquire.
func (g *upstreamGate) release() {
	g.active.Add(-1)
	if g.slots != nil {
		<-g.slots
	}
}

// turnAway counts a lookup that found the limit reached, and logs a warning
// at most every rateNoteEvery, so a flood of queries cannot flood the log
// too.
func (g *upstreamGate) turnAway() {
	g.stats.RecordTurnedAway()
	if n, ok := g.turned.tick(); ok && g.logger != nil {
		g.logger.Warnf("Upstream lookup limit reached (upstream_settings.max_concurrent_lookups = %d): %d new lookups turned away since the last warning; cached answers are still served",
			cap(g.slots), n)
	}
}

// sharedFanOut is one fan-out's result as handed to every caller.
type sharedFanOut struct {
	res *upstream.FanOutResult // nil when err is set
	// wire is res.BestResponse packed once the lookup is shared, or nil when
	// it is nil or a block (callers build their own blocked reply).
	wire    []byte
	cached  bool
	outcome stats.RefreshResult
	err     error // errTurnedAway or nil
}

// share packs the answer for callers that joined the lookup.
func (s *sharedFanOut) share() {
	if s.res.BestResponse != nil && !s.res.Blocked {
		s.wire = dnsmsg.PackCopy(s.res.BestResponse)
	}
}

// sharedWhitelist is one whitelist resolver query's result.
type sharedWhitelist struct {
	msg     *dns.Msg
	wire    []byte // msg packed once the query is shared
	cached  bool
	outcome stats.RefreshResult
	err     error
}

// share packs the answer for callers that joined the query.
func (s *sharedWhitelist) share() {
	if s.msg != nil {
		s.wire = dnsmsg.PackCopy(s.msg)
	}
}

// keys returns the cache key of query and its sharing key, the cache key
// plus the upstream query variant. Both are "" when query cannot be cached,
// and then is not shared either.
func (g *upstreamGate) keys(query *dns.Msg) (cacheKey, shareKey string) {
	if g.cache == nil {
		return "", ""
	}
	cacheKey = g.cache.Key(query)
	if cacheKey == "" {
		return "", ""
	}
	shareKey = cacheKey
	if g.edns != nil {
		if v := g.edns.UpstreamVariant(query); v != "" {
			shareKey += "/" + v
		}
	}
	return cacheKey, shareKey
}

// commitFanOut prepares a fan-out's answer for clients (EDNS options,
// DNAME synthesis) and stores the result for query under key:
//
//   - no upstream gave an answer: a failure to refresh (RFC 8767 section 4)
//     leaves any entry as it is and starts its failure recheck window, and
//     the failure is remembered (RFC 9520);
//   - a block: the blocked reply, whatever the other upstreams did;
//   - an answer: when Cacheable. Otherwise any entry stays as it is.
//
// A block or answer with a lifetime of 0 is not stored but removes the entry
// it replaces (see cache.PutKey). cached reports whether something was stored.
func (g *upstreamGate) commitFanOut(key string, query *dns.Msg, res *upstream.FanOutResult) (cached bool, outcome stats.RefreshResult) {
	if res.BestResponse == nil {
		if g.cacheOn {
			g.cache.MarkFailedKey(key)
		}
		g.failures.Add(key)
		return false, stats.RefreshFailed
	}
	g.failures.Clear(key)
	if res.Blocked {
		if !g.cacheOn {
			return false, stats.RefreshBlocked
		}
		if g.nameBlocks {
			g.cache.PutBlockedName(query, res.BlockedByName)
		}
		blocked := dnsmsg.MakeBlockedResponse(query, g.cfg.Blocking.Reply(clientBlockedTTL(g.cfg)), res.BlockedByName)
		return g.cache.PutKey(key, blocked, true, false), stats.RefreshBlocked
	}
	g.prepareAnswer(query, res.BestResponse)
	if !res.Cacheable {
		return false, stats.RefreshSkipped
	}
	if g.nameBlocks {
		// Every upstream answered and none blocked: if this type's lookup
		// blocked the name before, it no longer does.
		g.cache.UnblockName(query)
	}
	return g.cacheOn && g.cache.PutKey(key, res.BestResponse, false, false), stats.RefreshUpdated
}

// prepareAnswer turns resp, an upstream or whitelist resolver answer to
// query, into one that may be cached and served: hop-by-hop and
// policy-controlled EDNS options are filtered (RFC 6891, 7871, 7873, 5001),
// a missing DNAME-synthesized CNAME is added (RFC 6672), and the records
// that do not belong to the answer are removed (query_handling.
// scrub_responses; see dnsmsg.Scrub). RA is set, as clients get recursion
// from DNSieve. It runs after block detection, which sees the answer as the
// upstream sent it. Shared by live lookups, the cache background refresh and
// the whitelist resolver, so every entry holds what a live answer would.
func (g *upstreamGate) prepareAnswer(query, resp *dns.Msg) {
	if resp == nil {
		return
	}
	resp.RecursionAvailable = true
	g.edns.ProcessUpstreamResponse(resp)
	edns.SynthesizeDNAME(query, resp)
	if !g.cfg.QueryHandling.ScrubResponses {
		return
	}
	if n := dnsmsg.Scrub(query, resp); n > 0 && g.logger != nil && g.logger.DebugEnabled() {
		g.logger.Debugf("Removed %d record(s) not belonging to the answer to %s %s",
			n, query.Question[0].Header().Name, dns.TypeToString[dns.RRToType(query.Question[0])])
	}
}

// commitWhitelist stores the whitelist resolver's answer to query under key.
// A transport error, or an rcode other than NOERROR and NXDOMAIN, is a
// failure to refresh (RFC 8767 section 4): the entry stays as it is, and its
// failure recheck window starts. The failure is remembered (RFC 9520), not the
// answer: caching that would pin it for min_ttl.
func (g *upstreamGate) commitWhitelist(key string, m *dns.Msg, err error) (cached bool, outcome stats.RefreshResult) {
	if err != nil || !whitelistCacheable(m) {
		if g.cacheOn {
			g.cache.MarkFailedKey(key)
		}
		g.wlFailures.Add(key)
		if err != nil {
			return false, stats.RefreshFailed
		}
		return false, stats.RefreshSkipped
	}
	g.wlFailures.Clear(key)
	return g.cacheOn && g.cache.PutKey(key, m, false, true), stats.RefreshUpdated
}

// resolve fans query out to every upstream, or joins an identical fan-out
// already in flight (shared). Either way the lookup has stored its result
// in the cache, and the caller must not. One that has just failed is not
// repeated (errRecentFailure).
func (g *upstreamGate) resolve(ctx context.Context, query *dns.Msg) fanOut {
	cacheKey, shareKey := g.keys(query)
	if g.failures.Recent(cacheKey) {
		return fanOut{outcome: stats.RefreshFailed, err: errRecentFailure}
	}
	run := func() *sharedFanOut {
		l, ok := g.acquireFor(ctx)
		if !ok {
			return &sharedFanOut{outcome: stats.RefreshSkipped, err: errTurnedAway}
		}
		defer g.releaseFor(l)
		g.stats.RecordFanOut()
		s := &sharedFanOut{}
		if g.nameWait {
			nameKey := g.cache.NameKey(query)
			defer g.endName(nameKey, g.startName(nameKey, query), s)
		}
		s.res = g.resolver.Resolve(ctx, query)
		s.cached, s.outcome = g.commitFanOut(cacheKey, query, s.res)
		return s
	}
	own := func(s *sharedFanOut) fanOut {
		return fanOut{res: s.res, cached: s.cached, outcome: s.outcome, err: s.err}
	}
	if shareKey == "" {
		return own(run())
	}
	s, shared, joined := g.fanOuts.do(shareKey, run, (*sharedFanOut).share)
	if !joined {
		return own(s)
	}
	if res, ok := s.ownCopy(); ok {
		return fanOut{res: res, shared: shared, cached: s.cached && !shared, outcome: s.outcome, err: s.err}
	}
	// The run panicked or its answer did not pack: look it up alone.
	return own(run())
}

// waitForName waits for the fan-out in flight for query's name, if there
// is one for another record type, and returns its result when it was a
// block. It returns nil, at once or when that fan-out ends not blocked or
// ctx ends, when the caller must ask the upstreams itself.
func (g *upstreamGate) waitForName(ctx context.Context, query *dns.Msg) *upstream.FanOutResult {
	key := g.cache.NameKey(query)
	g.namesMu.Lock()
	f := g.names[key]
	g.namesMu.Unlock()
	if f == nil || f.qtype == dns.RRToType(query.Question[0]) {
		return nil
	}
	select {
	case <-f.done:
		return f.blocked
	case <-ctx.Done():
		return nil
	}
}

// startName records a fan-out for query as the one in flight for its name
// nameKey, and returns it; nil when one already is (or nameKey is "").
func (g *upstreamGate) startName(nameKey string, query *dns.Msg) *nameFlight {
	if nameKey == "" {
		return nil
	}
	g.namesMu.Lock()
	defer g.namesMu.Unlock()
	if g.names[nameKey] != nil {
		return nil
	}
	if g.names == nil {
		g.names = make(map[string]*nameFlight)
	}
	f := &nameFlight{done: make(chan struct{}), qtype: dns.RRToType(query.Question[0]), blocksName: cache.BlocksName(query)}
	g.names[nameKey] = f
	return f
}

// endName ends f, the fan-out in flight for the name nameKey (nil: none
// was recorded), with the result in s: lookups waiting in waitForName see
// whether it was a block. A fan-out that panicked leaves s.res nil, and
// they ask the upstreams themselves.
func (g *upstreamGate) endName(nameKey string, f *nameFlight, s *sharedFanOut) {
	if f == nil {
		return
	}
	g.namesMu.Lock()
	delete(g.names, nameKey)
	g.namesMu.Unlock()
	// Only a block that blocks the whole name is passed on (see
	// cache.BlocksName): one of AXFR, say, may be a refusal of the type.
	if s.res != nil && s.res.Blocked && s.res.BestResponse != nil && f.blocksName {
		f.blocked = s.res
	}
	close(f.done)
}

// ownCopy returns the caller's own copy of the result: the FanOutResult
// fields copied and BestResponse unpacked afresh. ok is false when there is
// no usable result; a turned-away lookup's is no FanOutResult at all.
func (s *sharedFanOut) ownCopy() (*upstream.FanOutResult, bool) {
	if s == nil {
		return nil, false
	}
	if s.err != nil {
		return nil, true
	}
	if s.res == nil {
		return nil, false
	}
	r := *s.res
	if r.BestResponse != nil && !r.Blocked {
		if s.wire == nil {
			return nil, false
		}
		m := dnsmsg.UnpackCopy(s.wire)
		if m == nil {
			return nil, false
		}
		r.BestResponse = m
	}
	return &r, true
}

// queryWhitelist asks the whitelist resolver, or joins an identical query
// already in flight; shared and caching as for resolve. The query does not
// follow ctx: one client hanging up must not fail the others waiting for it,
// so it is bounded by the upstream timeout instead.
func (g *upstreamGate) queryWhitelist(ctx context.Context, query *dns.Msg) whitelistAnswer {
	cacheKey, shareKey := g.keys(query)
	if g.wlFailures.Recent(cacheKey) {
		return whitelistAnswer{outcome: stats.RefreshFailed, err: errRecentFailure}
	}
	run := func() *sharedWhitelist {
		l, ok := g.acquireFor(ctx)
		if !ok {
			return &sharedWhitelist{outcome: stats.RefreshSkipped, err: errTurnedAway}
		}
		defer g.releaseFor(l)
		qctx := context.WithoutCancel(ctx)
		if g.timeout > 0 {
			var cancel context.CancelFunc
			qctx, cancel = context.WithTimeout(qctx, g.timeout)
			defer cancel()
		}
		start := time.Now()
		m, err := g.wlResolver.Query(qctx, query)
		g.stats.RecordWhitelistQuery(time.Since(start), err != nil || !whitelistCacheable(m))
		if err == nil {
			g.prepareAnswer(query, m)
		}
		s := &sharedWhitelist{msg: m, err: err}
		s.cached, s.outcome = g.commitWhitelist(cacheKey, m, err)
		return s
	}
	own := func(s *sharedWhitelist) whitelistAnswer {
		return whitelistAnswer{resp: s.msg, cached: s.cached, outcome: s.outcome, err: s.err}
	}
	if shareKey == "" {
		return own(run())
	}
	s, shared, joined := g.whitelist.do("wl/"+shareKey, run, (*sharedWhitelist).share)
	if !joined {
		return own(s)
	}
	if s != nil && (s.err != nil || s.wire != nil) {
		a := whitelistAnswer{shared: shared, cached: s.cached && !shared, outcome: s.outcome, err: s.err}
		if s.err != nil {
			return a
		}
		if a.resp = dnsmsg.UnpackCopy(s.wire); a.resp != nil {
			return a
		}
	}
	// The run panicked or its answer did not pack: ask alone.
	return own(run())
}

// protocolOf maps a downstream transport to its statistics bucket.
func protocolOf(t edns.Transport) stats.Protocol {
	switch t {
	case edns.TransportTCP:
		return stats.ProtoTCP
	case edns.TransportTLS:
		return stats.ProtoDoT
	case edns.TransportHTTPS:
		return stats.ProtoDoH
	}
	return stats.ProtoUDP
}
