// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
// Package server orchestrates the DNSieve downstream listeners and
// upstream resolution pipeline.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/domainlist"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/localzone"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// Handler processes DNS queries using the cache and upstream resolver.
type Handler struct {
	resolver          *upstream.Resolver
	whitelistResolver *upstream.WhitelistResolver
	blacklist         *domainlist.DomainList
	cache             *cache.Cache
	logger            *logging.Logger
	cfg               *config.Config
	edns              *edns.Middleware
	// stats collects the statistics report's query counters.
	stats *stats.Collector
	// gate sends cache misses upstream, sharing identical concurrent ones.
	gate *upstreamGate
	// local answers special-use and locally served names itself; nil when
	// local_zones is disabled.
	local *localzone.Set
	// acl is access_control.allow; conns applies it and downstream.limits
	// to the stream listeners.
	acl   *accessList
	conns *connLimiter
	// rate is downstream.rate_limit; nil when off.
	rate *rateLimiter
	// forwarded is downstream.doh.forwarded; nil when off.
	forwarded *forwarded
}

// NewHandler creates a new DNS query handler.
// wlResolver may be nil when the whitelist is disabled.
// blacklist may be nil when the blacklist is disabled.
func NewHandler(resolver *upstream.Resolver, wlResolver *upstream.WhitelistResolver, blacklist *domainlist.DomainList, c *cache.Cache, logger *logging.Logger, cfg *config.Config) *Handler {
	h := &Handler{
		resolver:          resolver,
		whitelistResolver: wlResolver,
		blacklist:         blacklist,
		cache:             c,
		logger:            logger,
		cfg:               cfg,
		edns:              edns.NewMiddleware(cfg),
		stats:             stats.New(),
	}
	h.acl = newAccessList(cfg)
	h.forwarded = newForwarded(cfg)
	h.conns = newConnLimiter(cfg, h.acl, logger)
	h.rate = newRateLimiter(cfg, logger)
	h.gate = newUpstreamGate(resolver, wlResolver, c, h.edns, h.stats, cfg, logger)
	if cfg.LocalZones.Enabled {
		h.local = localzone.New(cfg.LocalZones.Exclude)
	}
	// ECS "forward" mode sends the client's subnet upstream, and the answer is
	// tailored to it, so it is cached per forwarded subnet (RFC 7871 s7.3).
	if c != nil && cfg.Privacy.ECS.Mode == "forward" {
		c.SetKeyExtra(h.edns.ECSCacheKey)
	}
	// Serve-stale (RFC 8767): keep expired entries for the stale fallback.
	if c != nil && cfg.Cache.Enabled && cfg.Cache.ServeStale {
		c.SetServeStale(time.Duration(cfg.Cache.StaleMaxAge) * time.Second)
	}
	if c != nil {
		c.SetRefreshPause(h.staleRecheck())
	}
	return h
}

// handleWhitelistedQuery checks whether qname is whitelisted. When it is:
//  1. The cache is checked first for a prior Whitelisted=true entry and
//     returned immediately on a hit, avoiding an upstream round-trip.
//  2. On a miss the whitelist resolver is queried, the result is stored in
//     the cache with Whitelisted=true, and the response is returned.
//
// Returning nil continues processing through the normal pipeline (blacklist,
// general cache, upstreams). The second result is the time a cached reply has
// left (see cache.TimeLeft), 0 for a fresh one. A non-nil third result is a
// stale answer (RFC 8767; see stale.go), sent instead of the first.
func (h *Handler) handleWhitelistedQuery(ctx context.Context, query *dns.Msg, qname, qtype string, deadline time.Time) (*dns.Msg, uint32, *earlyReply) {
	if !h.whitelisted(qname) {
		return nil, 0, nil
	}
	h.logger.Debugf("Query %s %s -> whitelisted", qname, qtype)
	if resp, left := h.checkWhitelistCache(ctx, query, qname, qtype); resp != nil {
		return resp, left, nil
	}
	stale := h.staleEntry(query, true)
	if stale != nil && stale.FailedWithin(h.staleRecheck()) {
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonRecheck); sr != nil {
			return nil, 0, sr
		}
	}
	resp, sr := h.resolveWhitelistUpstream(ctx, query, qname, qtype, stale, deadline)
	return resp, 0, sr
}

// checkWhitelistCache looks for a whitelisted cache entry and returns it if
// found. Returns nil on a miss, when the cache is disabled, or when
// MakeCachedResponse fails (caller must fall through to the resolver).
func (h *Handler) checkWhitelistCache(ctx context.Context, query *dns.Msg, qname, qtype string) (*dns.Msg, uint32) {
	if !h.cfg.Cache.Enabled {
		return nil, 0
	}
	entry, refreshTriggered := h.cache.Get(query)
	if entry == nil {
		return nil, 0
	}
	if !entry.Whitelisted {
		// A non-whitelist entry exists (e.g. an outdated blocked entry not
		// yet invalidated after a whitelist reload). The whitelist always
		// wins, so we ignore it and re-query the resolver.
		h.logger.Debugf("Query %s %s -> whitelisted (non-whitelist cache entry present, querying resolver)", qname, qtype)
		return nil, 0
	}
	ttlSec, rtlSec := entryTTLs(entry)
	if refreshTriggered {
		h.logger.Debugf("Query %s %s -> whitelisted (cached, background-refresh queued, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
	} else {
		h.logger.Debugf("Query %s %s -> whitelisted (cached, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
	}
	resp := cache.MakeCachedResponse(query, entry)
	if resp == nil {
		// Corrupted wire bytes in stored entry; caller will re-query the
		// whitelist resolver.
		h.logger.Warnf("Whitelist cache entry for %s %s could not be unpacked, re-querying whitelist resolver", qname, qtype)
		return nil, 0
	}
	if h.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> whitelisted (cached)")
		ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
		ev.DNS.Cache = buildCacheInfo(entry, refreshTriggered)
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelInfo, ev)
	}
	return resp, cache.TimeLeft(entry)
}

// resolveWhitelistUpstream queries the whitelist resolver, stores the result
// in the cache (if enabled), and returns the response. stale, when not nil,
// is the expired entry to answer with instead if the resolver fails or does
// not answer within the client response timer (RFC 8767); that answer is the
// second result.
func (h *Handler) resolveWhitelistUpstream(ctx context.Context, query *dns.Msg, qname, qtype string, stale *cache.Entry, deadline time.Time) (*dns.Msg, *earlyReply) {
	h.logger.Debugf("Query %s %s -> whitelisted (querying resolver)", qname, qtype)
	var (
		a        whitelistAnswer
		timedOut bool
	)
	if h.clientTimer(stale) {
		a, timedOut = h.queryWhitelistTimed(ctx, query, qname, qtype, deadline)
	} else {
		a = h.queryWhitelistForClient(ctx, query)
	}
	if timedOut {
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonTimer); sr != nil {
			return nil, sr
		}
		// The stale entry did not unpack: wait for the lookup after all.
		a = h.queryWhitelistForClient(ctx, query)
	}
	resp, shared, err := a.resp, a.shared, a.err
	if shared {
		h.logger.Debugf("Query %s %s -> whitelisted (shared a resolver query already in flight)", qname, qtype)
	}
	if errors.Is(err, errTurnedAway) {
		return nil, h.turnedAwayReply(ctx, query, qname, qtype, stale)
	}
	if errors.Is(err, errRecentFailure) {
		return nil, h.recentFailureReply(ctx, query, qname, qtype, stale, 1)
	}
	// A transport error, or an rcode other than NOERROR and NXDOMAIN, is a
	// failure to refresh (RFC 8767 section 4), recorded by the lookup.
	failed := err != nil || !whitelistCacheable(resp)
	if failed && stale != nil {
		h.logger.Warnf("Whitelist resolver failed for %s %s, serving stale answer", qname, qtype)
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonFailed); sr != nil {
			return nil, sr
		}
	}
	if err != nil {
		h.logger.Warnf("Whitelist resolver error for %s %s: %v", qname, qtype, err)
		resp = dnsmsg.NewReply(query)
		resp.Rcode = dns.RcodeServerFailure
		resp.RecursionAvailable = true
		return resp, nil
	}
	resp.ID = query.ID
	// Echo this client's question as it spelled it: a shared answer carries
	// the first asker's (RFC 1035 s7.3; DNS 0x20 clients check the case).
	resp.Question = query.Question
	resp.RecursionAvailable = true
	cached := a.cached
	if cached {
		h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=false cached=true (whitelist resolver)", qname, qtype, dns.RcodeToString[resp.Rcode])
	} else {
		h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=false cached=false (whitelist resolver)", qname, qtype, dns.RcodeToString[resp.Rcode])
	}
	if h.logger.IsJSONEnabled() {
		rcode := dns.RcodeToString[resp.Rcode]
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> rcode="+rcode+" (whitelist resolver)")
		ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
		ev.DNS.Decision = &logging.DecisionInfo{
			Blocked:      false,
			BlockSource:  "whitelist",
			Cacheable:    cached,
			AllResponded: true,
			RCode:        rcode,
			Shared:       shared,
		}
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelInfo, ev)
	}
	return resp, nil
}

// handleBlacklistedQuery checks whether qname is blacklisted and, if so,
// returns a blocked response immediately without querying upstream.
// Returns nil when the query is not blacklisted (normal path continues).
func (h *Handler) handleBlacklistedQuery(ctx context.Context, query *dns.Msg, qname, qtype string) *dns.Msg {
	if !h.blacklisted(qname) {
		return nil
	}
	resp := dnsmsg.MakeBlockedResponse(query, h.cfg.Blocking.Reply(clientBlockedTTL(h.cfg)), "local-blacklist")
	h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=true (blacklist)",
		qname, qtype, dns.RcodeToString[resp.Rcode])
	if h.logger.IsJSONEnabled() {
		rcode := dns.RcodeToString[resp.Rcode]
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> blocked by blacklist")
		ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
		ev.DNS.Decision = buildBlacklistDecisionInfo(rcode)
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelInfo, ev)
	}
	return resp
}

// handleCacheHit looks up the query in the cache and returns a cached
// response and its entry if available. Returns nil on a cache miss or when
// disabled.
func (h *Handler) handleCacheHit(ctx context.Context, query *dns.Msg, qname, qtype string) (*dns.Msg, *cache.Entry) {
	if !h.cfg.Cache.Enabled {
		return nil, nil
	}
	entry, refreshTriggered := h.cache.Get(query)
	// A whitelisted entry holds an answer the upstreams did not check, and
	// this name is not whitelisted (any more).
	if entry == nil || entry.Whitelisted {
		return nil, nil
	}

	if h.logger.DebugEnabled() {
		ttlSec, rtlSec := entryTTLs(entry)
		if entry.Blocked {
			if refreshTriggered {
				h.logger.Debugf("Query %s %s -> blocked (cached, background-refresh queued, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
			} else {
				h.logger.Debugf("Query %s %s -> blocked (cached, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
			}
		} else {
			if refreshTriggered {
				h.logger.Debugf("Query %s %s -> cached (refresh window, background-refresh queued, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
			} else {
				h.logger.Debugf("Query %s %s -> cached (ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
			}
		}
	}
	resp := cache.MakeCachedResponse(query, entry)
	if resp != nil && h.logger.IsJSONEnabled() {
		h.emitCacheHitEvent(ctx, query, qname, qtype, entry, refreshTriggered, resp)
	}
	return resp, entry
}

// handleBlockedName answers query as blocked when the upstreams blocked a
// lookup of another record type of its name (blocking.block_all_types; see
// cache.Cache.BlockedName). It returns the reply and the whole seconds the
// block has left, or nil.
func (h *Handler) handleBlockedName(ctx context.Context, query *dns.Msg, qname, qtype string) (*dns.Msg, uint32) {
	entry := h.blockedName(query)
	if entry == nil {
		return nil, 0
	}
	left := cache.TimeLeft(entry)
	resp := dnsmsg.MakeBlockedResponse(query, h.cfg.Blocking.Reply(capTTL(clientBlockedTTL(h.cfg), left)), entry.BlockedBy)
	if h.logger.DebugEnabled() {
		ttlSec, rtlSec := entryTTLs(entry)
		h.logger.Debugf("Query %s %s -> blocked (name blocked for another type, cached, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
	}
	h.emitNameBlockEvent(ctx, query, qname, qtype, resp, entry)
	return resp, left
}

// emitNameBlockEvent logs the JSON event of a query blocked with another
// record type of its name: from the cache (entry) or from a lookup in
// flight (entry nil).
func (h *Handler) emitNameBlockEvent(ctx context.Context, query *dns.Msg, qname, qtype string, resp *dns.Msg, entry *cache.Entry) {
	if !h.logger.IsJSONEnabled() {
		return
	}
	ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server", qname+" "+qtype+" -> blocked (name)")
	ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
	if entry != nil {
		ev.DNS.Cache = buildCacheInfo(entry, false)
	}
	ev.DNS.Decision = buildBlockDecisionInfo("name", dns.RcodeToString[resp.Rcode])
	ev.DNS.Response = buildResponseInfo(resp)
	h.logger.LogEvent(logging.LevelInfo, ev)
}

// emitCacheHitEvent builds and logs a structured JSON event for a cache hit.
func (h *Handler) emitCacheHitEvent(ctx context.Context, query *dns.Msg, qname, qtype string, entry *cache.Entry, refreshTriggered bool, resp *dns.Msg) {
	level := logging.LevelInfo
	msg := qname + " " + qtype + " -> cache hit"
	if entry.Blocked {
		msg = qname + " " + qtype + " -> blocked (cached)"
	}
	ev := logging.NewDNSQueryEvent(level, "server", msg)
	ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
	ev.DNS.Cache = buildCacheInfo(entry, refreshTriggered)
	ev.DNS.Response = buildResponseInfo(resp)
	h.logger.LogEvent(level, ev)
}

// prepareClientResponse applies the client-side EDNS policy to resp, the
// answer to query, just before it is written to a downstream client. Shared
// by every listener so the transports cannot drift apart.
//
//   - RFC 6891: an OPT record only when the client sent one.
//   - RFC 9715: advertise the proxy's UDP buffer size.
//   - RFC 7828: TCP keepalive on plain TCP and DoT.
//   - RFC 7830/8467: padding on DoT and DoH when the client asked.
//   - RFC 3225: echo the client's DO bit; no DNSSEC records for a client
//     without DO (dnsmsg.StripDNSSEC).
//   - RFC 7871: no ECS option for a client that sent none.
//   - RFC 1035 s4.1.1 / RFC 4035 s3.1.6: RD and CD are copied from the query.
//   - RFC 6840 s5.8: AD is kept only when the query set DO or AD.
func (h *Handler) prepareClientResponse(query, resp *dns.Msg, transport edns.Transport) {
	if resp == nil {
		return
	}
	h.stats.RecordProtocol(protocolOf(transport))
	if query.Opcode == dns.OpcodeQuery {
		resp.RecursionDesired = query.RecursionDesired
		resp.CheckingDisabled = query.CheckingDisabled
	}
	do := edns.ClientRequestsDNSSEC(query)
	if !do {
		if !query.AuthenticatedData {
			resp.AuthenticatedData = false
		}
		if len(query.Question) > 0 {
			dnsmsg.StripDNSSEC(resp, dns.RRToType(query.Question[0]))
		}
	}
	edns.DropUnsolicited(query, resp)
	h.edns.PrepareClientResponse(resp, transport, edns.ClientHasEDNS(query), edns.ClientHasPadding(query))
	resp.Security = do
}

// HandleQuery processes a single DNS query and returns the response.
// This is the core logic shared by all downstream listeners.
//
// Flow:
//  1. Handle DDR (RFC 9461/9462) if applicable
//  2. Whitelist check -> if whitelisted: check whitelist cache -> hit: return; miss: resolve via whitelist resolver, cache(Whitelisted=true), return
//  3. Blacklist check -> return blocked response if matched (no cache read or write)
//  4. Check general cache -> return cached if hit
//  5. Fan out to all upstreams concurrently (with EDNS middleware)
//  6. If any upstream signals blocked -> cache blocked, return 0.0.0.0/::
//  7. If not blocked and all responded -> cache from 1st priority, return
//  8. If some failed -> don't cache, return best available for cache.stale_ttl at most
//  9. Process DNAME synthesis (RFC 6672)
//  10. Process EDNS response options
func (h *Handler) HandleQuery(ctx context.Context, query *dns.Msg) *dns.Msg {
	resp, _ := h.handle(ctx, query)
	return resp
}

// replyInfo is what the DoH listener needs to know about a reply beyond the
// message itself, to set its Cache-Control header (see setCacheControl).
type replyInfo struct {
	// blocked marks a blocked reply, which gets a max-age whatever its rcode
	// (a refused-mode block is REFUSED).
	blocked bool
	// emptyTTL is the max-age of a reply with no answer or authority record.
	emptyTTL uint32
}

// handle is HandleQuery, also describing the reply for the DoH listener.
//
// The client TTL policy (cache.client_min_ttl, cache.negative_min_ttl; see
// dnsmsg.ApplyClientTTLs) is applied to every answer here, after it has been
// cached, so the cache keeps the upstream TTLs. Blocked replies carry
// cache.client_blocked_ttl from MakeBlockedResponse instead.
func (h *Handler) handle(ctx context.Context, query *dns.Msg) (*dns.Msg, replyInfo) {
	start := time.Now()
	resp, info, outcome := h.process(ctx, query, start)
	// NSID substitute (RFC 5001). It answers this client's request only, so
	// it is added after the answer was cached.
	h.edns.HandleNSIDSubstitute(query, resp)
	h.recordQuery(outcome, resp, time.Since(start))
	return resp, info
}

// recordQuery adds one answered query to the statistics.
func (h *Handler) recordQuery(o stats.Outcome, resp *dns.Msg, d time.Duration) {
	rcode := 0
	if resp != nil {
		rcode = int(resp.Rcode)
	}
	h.stats.RecordQuery(o, rcode, d)
	switch o {
	case stats.OutcomeCached, stats.OutcomeCachedBlocked, stats.OutcomeNameBlocked, stats.OutcomeNameBlockedWait:
		h.stats.RecordSaved(h.resolver.Upstreams())
	case stats.OutcomeWhitelistCached:
		h.stats.RecordSaved(1)
	}
}

// process is handle, also saying how the query was answered. start is when
// the query arrived. Each step returns a nil reply when it does not answer
// the query, and the next one is tried.
func (h *Handler) process(ctx context.Context, query *dns.Msg, start time.Time) (*dns.Msg, replyInfo, stats.Outcome) {
	if resp := rejectQuery(query); resp != nil {
		return resp, replyInfo{}, stats.OutcomeRejected
	}

	qname := normalizeQueryName(query.Question[0].Header().Name)
	qtype := dns.TypeToString[dns.RRToType(query.Question[0])]

	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s from client", qname, qtype)
	}

	// Step 0: names and types DNSieve answers itself
	if resp, outcome := h.answerLocally(ctx, query, qname, qtype); resp != nil {
		return resp, h.answerInfo(0), outcome
	}

	// RFC 8767 client response timer: it starts when the query arrives.
	deadline := start.Add(time.Duration(h.cfg.Cache.StaleClientTimeoutMS) * time.Millisecond)

	// Step 1: Whitelist check -- bypass all blocking upstreams
	resp, left, sr := h.handleWhitelistedQuery(ctx, query, qname, qtype, deadline)
	if sr != nil {
		return sr.resp, sr.info, sr.outcome
	}
	if resp != nil {
		h.applyClientTTLs(query, resp)
		outcome := stats.OutcomeWhitelistResolved
		if left > 0 {
			outcome = stats.OutcomeWhitelistCached
		}
		return resp, h.answerInfo(left), outcome
	}

	// Step 2: Blacklist check -- block immediately without upstream query
	if resp := h.handleBlacklistedQuery(ctx, query, qname, qtype); resp != nil {
		return resp, h.blockedInfo(0), stats.OutcomeBlacklisted
	}

	// Step 3: Cache
	if resp, info, outcome := h.answerFromCache(ctx, query, qname, qtype); resp != nil {
		return resp, info, outcome
	}

	// Step 4: Upstreams
	return h.answerFromUpstreams(ctx, query, qname, qtype, deadline)
}

// answerLocally answers the queries that never reach the lists, the cache or
// an upstream: DDR, local zones and ANY. It returns nil for any other.
func (h *Handler) answerLocally(ctx context.Context, query *dns.Msg, qname, qtype string) (*dns.Msg, stats.Outcome) {
	// Step 0: DDR (RFC 9461/9462)
	if ddrResp := edns.HandleDDR(query, h.cfg); ddrResp != nil {
		ddrResp.Extra = h.designatedAddrs(ctx, h.cfg.DDR.TargetName())
		h.logger.Debugf("Query %s %s -> DDR response", qname, qtype)
		return ddrResp, stats.OutcomeDDR
	}

	// Step 0b: special-use and locally served names (RFC 6303, RFC 6761 and
	// others; see package localzone). They are answered here, before the
	// whitelist, blacklist and cache, and never reach an upstream. An
	// excluded zone takes the normal path.
	if resp := h.local.Answer(query); resp != nil {
		if h.logger.DebugEnabled() {
			z, _ := h.local.Match(query.Question[0].Header().Name)
			h.logger.Debugf("Query %s %s -> local zone %s: rcode=%s", qname, qtype, z.Name, dns.RcodeToString[resp.Rcode])
		}
		return resp, stats.OutcomeLocal
	}

	// Step 0c: ANY queries (RFC 8482), answered here unless the name is
	// known to be blocked, which the blocking steps answer.
	if resp := h.minimalANY(ctx, query, qname); resp != nil {
		h.logger.Debugf("Query %s %s -> minimal ANY answer (RFC 8482)", qname, qtype)
		return resp, stats.OutcomeLocal
	}
	return nil, 0
}

// designatedAddrs returns the A and AAAA answers for name, for the additional
// section of a DDR answer (RFC 9462 section 4). They are looked up the way a
// client's query for name is; one that fails or is blocked is left out.
func (h *Handler) designatedAddrs(ctx context.Context, name string) []dns.RR {
	var (
		wg    sync.WaitGroup
		found [2][]dns.RR
	)
	for i, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		wg.Go(func() {
			q := dnsutil.SetQuestion(new(dns.Msg), name, qtype)
			resp, info, _ := h.process(ctx, q, time.Now())
			if resp != nil && resp.Rcode == dns.RcodeSuccess && !info.blocked {
				found[i] = resp.Answer
			}
		})
	}
	wg.Wait()
	return slices.Concat(found[0], found[1])
}

// answerFromCache answers query from the cache: as blocked when its name is,
// else with its own unexpired entry. It returns nil when there is neither.
func (h *Handler) answerFromCache(ctx context.Context, query *dns.Msg, qname, qtype string) (*dns.Msg, replyInfo, stats.Outcome) {
	// Step 3a: a block of the name, from a lookup of another record type
	// (blocking.block_all_types). It comes before this type's own entry,
	// which it is newer than: an answer to that type's lookup would have
	// removed it only if that type had made the block.
	if resp, left := h.handleBlockedName(ctx, query, qname, qtype); resp != nil {
		return resp, h.blockedInfo(left), stats.OutcomeNameBlocked
	}

	// Step 3b: Cache lookup
	resp, entry := h.handleCacheHit(ctx, query, qname, qtype)
	if resp == nil {
		return nil, replyInfo{}, 0
	}
	left := cache.TimeLeft(entry)
	if entry.Blocked {
		// Already capped at the time left by MakeCachedResponse.
		return resp, h.blockedInfo(left), stats.OutcomeCachedBlocked
	}
	h.applyClientTTLs(query, resp)
	return resp, h.answerInfo(left), stats.OutcomeCached
}

// answerFromUpstreams answers query by asking the upstreams, or with a stale
// answer when they cannot (RFC 8767). deadline is when the client response
// timer runs out.
func (h *Handler) answerFromUpstreams(ctx context.Context, query *dns.Msg, qname, qtype string, deadline time.Time) (*dns.Msg, replyInfo, stats.Outcome) {
	stale := h.staleEntry(query, false)
	o, sr := h.resolveOrStale(ctx, query, qname, qtype, stale, deadline)
	if sr != nil {
		return sr.resp, sr.info, sr.outcome
	}
	// The lookup has stored its result in the cache (see commitFanOut).
	switch {
	case o.res.Blocked:
		return h.upstreamBlockedReply(ctx, query, qname, qtype, o)
	case o.res.BestResponse == nil:
		return h.upstreamsFailedReply(ctx, query, qname, qtype, o, stale)
	}
	return h.upstreamAnswer(ctx, query, qname, qtype, o)
}

// resolveOrStale asks the upstreams for query. An identical query already
// waiting for them is joined rather than repeated (shared). The lookup
// stores its own result in the cache.
//
// stale, an expired entry that may still be served (RFC 8767), or nil, is
// the fallback: right away when a lookup for it failed within the failure
// recheck window, or when the upstreams have not answered within the client
// response timer. That reply, or the one to a lookup turned away or that has
// just failed, is returned instead of the result. Failed upstreams are left to the caller.
func (h *Handler) resolveOrStale(ctx context.Context, query *dns.Msg, qname, qtype string, stale *cache.Entry, deadline time.Time) (fanOut, *earlyReply) {
	if stale != nil && stale.FailedWithin(h.staleRecheck()) {
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonRecheck); sr != nil {
			return fanOut{}, sr
		}
	}
	var (
		o        fanOut
		timedOut bool
	)
	if h.clientTimer(stale) {
		o, timedOut = h.resolveTimed(ctx, query, qname, qtype, deadline)
	} else {
		o = h.resolveForClient(ctx, query)
	}
	if timedOut {
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonTimer); sr != nil {
			return fanOut{}, sr
		}
		// The stale entry did not unpack: wait for the lookup after all.
		o = h.resolveForClient(ctx, query)
	}
	if o.shared && h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s -> shared an upstream lookup already in flight", qname, qtype)
	}
	if errors.Is(o.err, errTurnedAway) {
		return fanOut{}, h.turnedAwayReply(ctx, query, qname, qtype, stale)
	}
	if errors.Is(o.err, errRecentFailure) {
		return fanOut{}, h.recentFailureReply(ctx, query, qname, qtype, stale, h.resolver.Upstreams())
	}
	return o, nil
}

// upstreamsFailedReply answers query when no upstream gave an answer, which
// is a failure to refresh (RFC 8767 section 4): with the stale answer when
// there is one, else SERVFAIL. The lookup started the entry's failure
// recheck window.
func (h *Handler) upstreamsFailedReply(ctx context.Context, query *dns.Msg, qname, qtype string, o fanOut, stale *cache.Entry) (*dns.Msg, replyInfo, stats.Outcome) {
	if stale != nil {
		h.logger.Warnf("All upstreams failed for %s %s, serving stale answer", qname, qtype)
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonFailed); sr != nil {
			return sr.resp, sr.info, sr.outcome
		}
	}
	h.logger.Warnf("All upstreams failed for %s %s", qname, qtype)
	resp := dnsmsg.NewReply(query)
	resp.Rcode = dns.RcodeServerFailure
	resp.RecursionAvailable = true
	h.logger.Debugf("Query %s %s -> final: rcode=SERVFAIL blocked=false cached=false", qname, qtype)
	if h.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelWarn, "server",
			qname+" "+qtype+" -> SERVFAIL (all upstreams failed)")
		ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
		ev.DNS.Upstream = buildUpstreamInfos(o.res.Results, h.resolver.SlowThreshold())
		ev.DNS.Decision = &logging.DecisionInfo{
			Blocked:      false,
			Cacheable:    false,
			AllResponded: false,
			RCode:        "SERVFAIL",
			Shared:       o.shared,
		}
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelWarn, ev)
	}
	return resp, replyInfo{}, stats.OutcomeUpstreamFailed
}

// upstreamBlockedReply answers query as blocked by the lookup o.
func (h *Handler) upstreamBlockedReply(ctx context.Context, query *dns.Msg, qname, qtype string, o fanOut) (*dns.Msg, replyInfo, stats.Outcome) {
	resp := dnsmsg.MakeBlockedResponse(query, h.cfg.Blocking.Reply(clientBlockedTTL(h.cfg)), o.res.BlockedByName)
	rcode := dns.RcodeToString[resp.Rcode]
	outcome := stats.OutcomeUpstreamBlocked
	if o.byName {
		// A lookup of another record type of the name was blocked
		// while this one waited for it (blocking.wait_for_same_name).
		h.logger.Debugf("Query %s %s -> blocked with the lookup of another type of the name, by %s", qname, qtype, o.res.BlockedBy)
		h.emitNameBlockEvent(ctx, query, qname, qtype, resp, nil)
		outcome = stats.OutcomeNameBlockedWait
	} else {
		if h.logger.DebugEnabled() {
			h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=true cached=%v",
				qname, qtype, rcode, o.cached)
		}
		h.emitBlockedQueryEvent(ctx, query, qname, qtype, o.res, rcode, o.cached, o.shared, resp)
	}
	return resp, h.blockedInfo(0), outcome
}

// upstreamAnswer answers query with the best response of the lookup o, which
// has cached it if it could. EDNS option filtering and DNAME synthesis
// (RFC 6672) were done by the lookup (commitFanOut), before it stored the
// answer.
func (h *Handler) upstreamAnswer(ctx context.Context, query *dns.Msg, qname, qtype string, o fanOut) (*dns.Msg, replyInfo, stats.Outcome) {
	resp := o.res.BestResponse
	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s -> rcode=%s cacheable=%v allResponded=%v",
			qname, qtype, dns.RcodeToString[resp.Rcode], o.res.Cacheable, o.res.AllResponded)
	}

	if h.logger.IsJSONEnabled() {
		rcode := dns.RcodeToString[resp.Rcode]
		h.emitUpstreamQueryEvent(ctx, query, qname, qtype, o.res, rcode, o.cached, o.shared, resp)
	}
	resp.ID = query.ID
	// Echo this client's question as it spelled it: a shared answer carries
	// the first asker's, and an upstream may change the case.
	resp.Question = query.Question
	// Set RA (Recursion Available) since we perform recursive resolution for
	// clients. Required by RFC 1035 s4.1.1 for recursive servers.
	resp.RecursionAvailable = true
	// The client TTL policy, after the lookup stored the upstream TTLs.
	info := h.answerInfo(0)
	if o.res.Cacheable {
		h.applyClientTTLs(query, resp)
	} else {
		// Not every upstream confirmed this answer, so it is only good until
		// the next lookup, which may find a block: no minimum applies to it.
		dnsmsg.CapTTLs(resp, ttlSetting(h.cfg.Cache.StaleTTL))
		info = replyInfo{}
	}
	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=false cached=%v",
			qname, qtype, dns.RcodeToString[resp.Rcode], o.cached)
	}
	return resp, info, stats.OutcomeUpstream
}

// applyClientTTLs applies the client TTL policy to an answer for query (see
// dnsmsg.ApplyClientTTLs). A cached copy must already have been stored.
func (h *Handler) applyClientTTLs(query, resp *dns.Msg) {
	dnsmsg.ApplyClientTTLs(resp, dnsmsg.ClientTTLPolicy{
		Floor:        ttlSetting(h.cfg.Cache.ClientMinTTL),
		NegMin:       ttlSetting(h.cfg.Cache.NegativeMinTTL),
		RaiseMinimum: !edns.ClientRequestsDNSSEC(query),
	})
}

// answerInfo describes an answer served with left seconds of cache lifetime
// remaining, or 0 for a fresh one. One with no records gets the record floor
// as its max-age, never more than the time left.
func (h *Handler) answerInfo(left uint32) replyInfo {
	return replyInfo{emptyTTL: capTTL(ttlSetting(h.cfg.Cache.ClientMinTTL), left)}
}

// blockedInfo describes a blocked reply, as answerInfo does an answer. One
// with no records (refused mode) gets the blocked TTL as its max-age.
func (h *Handler) blockedInfo(left uint32) replyInfo {
	return replyInfo{blocked: true, emptyTTL: capTTL(clientBlockedTTL(h.cfg), left)}
}

// capTTL returns ttl, or left when that is lower and not 0 (0 = uncapped).
func capTTL(ttl, left uint32) uint32 {
	if left != 0 && left < ttl {
		return left
	}
	return ttl
}

// clientBlockedTTL is cache.client_blocked_ttl as a record TTL.
func clientBlockedTTL(cfg *config.Config) uint32 {
	return ttlSetting(cfg.Cache.ClientBlockedTTL)
}

// ttlSetting converts a validated TTL setting to a record TTL, clamping a
// value Validate would have rejected rather than wrapping it.
func ttlSetting(v int) uint32 {
	switch {
	case v < 0:
		return 0
	case v > config.MaxRecordTTL:
		return config.MaxRecordTTL
	}
	return uint32(v)
}

// whitelistCacheable reports whether a whitelist resolver reply is an answer
// worth caching. The whitelist resolver does no filtering, so it has no
// block signals: only NOERROR and NXDOMAIN are answers, and every other
// rcode, REFUSED included, is a failure (see dnsmsg.BlockSignals.Inspect).
func whitelistCacheable(resp *dns.Msg) bool {
	return !dnsmsg.NoBlockSignals().Inspect(resp).ServFail
}

// blockedByText names the upstream that signalled a block and, when known,
// the block signal of it that matched, e.g. "dns.quad9.net (nxdomain_no_soa)".
func blockedByText(result *upstream.FanOutResult) string {
	if result.BlockSignal == "" {
		return result.BlockedBy
	}
	return result.BlockedBy + " (" + result.BlockSignal + ")"
}

// acceptMsg is the DNS library's early request check (dns.Server
// MsgAcceptFunc) on the plain UDP, plain TCP and DoT listeners, and the DoH
// handler applies it too. It only drops responses (QR=1) and leaves the rest
// to rejectQuery: the library's default check would reply without the
// client's OPT record (RFC 6891 s6.1.1) and reject queries for RRSIG.
func acceptMsg(m *dns.Msg) dns.MsgAcceptAction {
	if m.Response {
		return dns.MsgIgnore
	}
	return dns.MsgAccept
}

// formErrReply is the reply to a query whose header and question parse but
// whose remaining records do not, such as one with two OPT records in the
// additional section (RFC 6891 s6.1.1: FORMERR is a MUST) or a truncated
// additional record (RFC 1035 s4.1.1: FORMERR, "unable to interpret the
// query"). It is built from a fresh header-and-question parse, since a failed
// full parse can leave a message half filled. It has no OPT record: the
// library could not read the client's.
//
// rejectQuery's header and question checks come first. Nil for a message
// that gets no reply: an unreadable question, or a response (QR=1).
//
// wire is the query as received: the bare message, without the length prefix
// the library keeps in Msg.Data.
func formErrReply(wire []byte) *dns.Msg {
	q := &dns.Msg{Options: dns.MsgOptionUnpackQuestion}
	dnsmsg.SetWire(q, wire)
	if err := q.Unpack(); err != nil || acceptMsg(q) == dns.MsgIgnore {
		return nil
	}
	if resp := rejectQuery(q); resp != nil {
		return resp
	}
	resp := dnsmsg.NewReply(q)
	resp.Rcode = dns.RcodeFormatError
	return resp
}

// rejectQuery returns the error reply for a query DNSieve does not process,
// or nil for one it does. The checks, in order:
//   - NOTIMP for an opcode other than QUERY (RFC 8906 s3.1.4).
//   - FORMERR unless there is exactly one question (RFC 9619 s4). Only the
//     first is echoed: the library cannot pack more.
//   - FORMERR for more than one OPT record (RFC 6891 s6.1.1), counting the
//     answer and authority sections too.
//   - BADVERS for an EDNS version above 0 (RFC 6891 s6.1.3).
//   - FORMERR for a malformed ECS option (edns.QueryECSMalformed).
//
// prepareClientResponse then adds an OPT record if the client sent one.
func rejectQuery(query *dns.Msg) *dns.Msg {
	var rcode uint16
	switch {
	case query.Opcode != dns.OpcodeQuery:
		rcode = dns.RcodeNotImplemented
	case len(query.Question) != 1:
		rcode = dns.RcodeFormatError
	case edns.OPTRecordCount(query) > 1:
		rcode = dns.RcodeFormatError
	case query.Version != 0:
		rcode = dns.RcodeBadVers
	case edns.QueryECSMalformed(query):
		rcode = dns.RcodeFormatError
	default:
		return nil
	}
	return errorReply(query, rcode)
}

// errorReply is the reply with rcode to a query DNSieve does not process.
// Only the first question is echoed: the library cannot pack more.
func errorReply(query *dns.Msg, rcode uint16) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	if len(resp.Question) > 1 {
		resp.Question = resp.Question[:1]
	}
	resp.Rcode = rcode
	return resp
}

// screenRecords is the most records past the question a query may claim
// and still be unpacked. A standard query carries at most two, an OPT
// record (RFC 6891) and a TSIG (RFC 8945) or SIG(0) (RFC 2931), all in the
// additional section, so the limit leaves room for any real client while a
// query that claims thousands is refused from its header (screenQuery).
const screenRecords = 8

// screenQuery is the check a query gets once its header and question are
// read and before the rest is unpacked. A query whose header claims more
// than screenRecords records past the question is answered from the header
// alone, so it costs no more to turn away than an ordinary query, however
// many records it claims:
//   - NOTIMP for an opcode other than QUERY (RFC 8906 s3.1.4), so a NOTIFY
//     or UPDATE that carries records gets the answer its opcode would;
//   - otherwise FORMERR (RFC 1035 s4.1.1, "unable to interpret the query").
//
// The reply has no OPT record, as the client's was never read. It returns
// nil to go on; every other check is rejectQuery's, after the full unpack.
// The counts are read from m's wire bytes; a message with none (one built
// in code) passes.
func screenQuery(m *dns.Msg) *dns.Msg {
	if n, ok := dnsmsg.HeaderRecords(dnsmsg.Wire(m)); !ok || n <= screenRecords {
		return nil
	}
	if m.Opcode != dns.OpcodeQuery {
		return errorReply(m, dns.RcodeNotImplemented)
	}
	return errorReply(m, dns.RcodeFormatError)
}

// admit runs the checks every listener makes once a query's header and
// question are read and before the rest is unpacked: the client's rate
// limit (downstream.rate_limit; UDP counts apart from the connection-based
// transports), then screenQuery. A query that may go on gets (nil, true).
// Otherwise ok is false and resp is the reply to send, or nil to send
// nothing (a UDP query over the limit that is dropped).
func (h *Handler) admit(client netip.Addr, udp bool, query *dns.Msg) (resp *dns.Msg, ok bool) {
	switch h.rate.check(client, udp) {
	case rateDrop:
		return nil, false
	case rateTruncate:
		return truncatedReply(query), false
	case rateRefuse:
		return errorReply(query, dns.RcodeRefused), false
	}
	if resp := screenQuery(query); resp != nil {
		return resp, false
	}
	return nil, true
}

// emitBlockedQueryEvent logs the JSON event of a blocked upstream result.
// When result.WaitAll is non-nil (early-block path) it waits in a goroutine
// for every upstream before logging; otherwise it logs at once. cached says
// whether the reply was cached.
func (h *Handler) emitBlockedQueryEvent(ctx context.Context, query *dns.Msg, qname, qtype string, result *upstream.FanOutResult, rcode string, cached, shared bool, blockedResp *dns.Msg) {
	if !h.logger.IsJSONEnabled() {
		return
	}
	if result.WaitAll != nil {
		// Early block: capture the response info now; the event itself is
		// only logged once every upstream has answered.
		respInfo := buildResponseInfo(blockedResp)
		blockedBy := blockedByText(result)
		slowThr := h.resolver.SlowThreshold()
		clientInfo := buildClientInfo(query, ClientMetaFrom(ctx))
		go func() {
			allResults := result.WaitAll()
			allResponded := countOKResults(allResults) == len(allResults)
			ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
				qname+" "+qtype+" -> blocked by "+blockedBy)
			ev.DNS.Request = clientInfo
			ev.DNS.Upstream = buildUpstreamInfos(allResults, slowThr)
			ev.DNS.Decision = &logging.DecisionInfo{
				Blocked:      true,
				BlockSource:  "upstream",
				Cacheable:    cached,
				AllResponded: allResponded,
				RCode:        rcode,
				Shared:       shared,
			}
			ev.DNS.Response = respInfo
			h.logger.LogEvent(logging.LevelInfo, ev)
		}()
		return
	}
	h.emitUpstreamQueryEvent(ctx, query, qname, qtype, result, rcode, cached, shared, blockedResp)
}

// countOKResults returns the number of non-nil OK results.
func countOKResults(results []*upstream.Result) int {
	n := 0
	for _, r := range results {
		if r != nil && r.OK() {
			n++
		}
	}
	return n
}

// emitUpstreamQueryEvent builds and logs a structured JSON event for a query
// resolved via upstream servers. resp is the response that was sent to the client.
func (h *Handler) emitUpstreamQueryEvent(ctx context.Context, query *dns.Msg, qname, qtype string, result *upstream.FanOutResult, rcode string, cached, shared bool, resp *dns.Msg) {
	level := logging.LevelInfo
	msg := qname + " " + qtype + " -> rcode=" + rcode
	if result.Blocked {
		msg = qname + " " + qtype + " -> blocked by " + blockedByText(result)
	}
	ev := logging.NewDNSQueryEvent(level, "server", msg)
	ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
	ev.DNS.Upstream = buildUpstreamInfos(result.Results, h.resolver.SlowThreshold())
	ev.DNS.Decision = buildDecisionInfo(result, rcode, cached)
	ev.DNS.Decision.Shared = shared
	ev.DNS.Response = buildResponseInfo(resp)
	h.logger.LogEvent(level, ev)
}

// refreshFunc returns the background-refresh callback for the cache.
// Whitelisted entries are refreshed via the whitelist resolver (keeping
// Whitelisted=true); normal entries fan out to all upstreams with
// block-consensus. Refreshes share h's upstream lookups with client
// queries (a refresh joins a client's lookup already in flight for the same
// name, and client misses join a refresh's) and count in h's statistics.
func (h *Handler) refreshFunc() func(*dns.Msg) {
	return newRefresher(h.gate, h.logger, h.stats).refresh
}

// newRefresher returns a refresher sending its lookups through gate.
// st may be nil.
func newRefresher(gate *upstreamGate, logger *logging.Logger, st *stats.Collector) *refresher {
	return &refresher{
		gate:   gate,
		stats:  st,
		logger: logger,
	}
}

// refresher holds what the cache background refresh needs. Its resolvers,
// cache and EDNS middleware are the gate's, and the gate's lookups store
// their own results.
type refresher struct {
	gate   *upstreamGate
	stats  *stats.Collector
	logger *logging.Logger
}

// refresh re-resolves query and stores the result in the cache.
func (r *refresher) refresh(query *dns.Msg) {
	qname, qtype := refreshQueryInfo(query)
	r.logger.Debugf("Cache background-refresh started: %s %s", qname, qtype)

	ctx := context.Background() // the lookups have their own timeout
	if r.gate.wlResolver != nil && r.gate.wlResolver.IsWhitelisted(qname) {
		r.refreshWhitelisted(ctx, query, qname, qtype)
		return
	}
	r.refreshFanOut(ctx, query, qname, qtype)
}

// refreshWhitelisted refreshes a whitelisted entry via the whitelist resolver.
func (r *refresher) refreshWhitelisted(ctx context.Context, query *dns.Msg, qname, qtype string) {
	a := r.gate.queryWhitelist(ctx, query)
	switch {
	case errors.Is(a.err, errTurnedAway):
		// Not a failure of the resolver: the entry keeps serving.
		r.stats.RecordRefresh(stats.RefreshSkipped)
		r.logger.Debugf("Cache background-refresh (whitelist) skipped (upstream lookup limit reached): %s %s", qname, qtype)
		return
	case a.shared:
		// A client miss for the same name is asking the resolver right
		// now; its lookup stores what it gets.
		r.stats.RecordRefresh(stats.RefreshShared)
		r.stats.RecordSaved(1)
		r.logger.Debugf("Cache background-refresh (whitelist) shared a client query already in flight: %s %s", qname, qtype)
		return
	}
	r.stats.RecordRefresh(a.outcome)
	switch a.outcome {
	case stats.RefreshFailed:
		r.logger.Debugf("Cache background-refresh (whitelist) failed: %s %s: %v", qname, qtype, a.err)
		return
	case stats.RefreshSkipped:
		r.logger.Debugf("Cache background-refresh (whitelist) skipped (rcode=%s): %s %s", dns.RcodeToString[a.resp.Rcode], qname, qtype)
		return
	}
	rcode := dns.RcodeToString[a.resp.Rcode]
	r.logger.Debugf("Cache background-refresh (whitelist) success: %s %s (rcode=%s)", qname, qtype, rcode)
	if r.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> background-refresh rcode="+rcode+" (whitelist resolver)")
		ev.DNS.Request = buildClientInfo(query, nil)
		ev.DNS.Decision = &logging.DecisionInfo{
			Blocked:      false,
			BlockSource:  "whitelist",
			Cacheable:    a.cached,
			AllResponded: true,
			RCode:        rcode,
		}
		r.logger.LogEvent(logging.LevelInfo, ev)
	}
}

// refreshFanOut refreshes an entry by fanning out to every upstream.
func (r *refresher) refreshFanOut(ctx context.Context, query *dns.Msg, qname, qtype string) {
	o := r.gate.resolve(ctx, query)
	switch {
	case errors.Is(o.err, errTurnedAway):
		// Not a failure of the upstreams: the entry keeps serving.
		r.stats.RecordRefresh(stats.RefreshSkipped)
		r.logger.Debugf("Cache background-refresh skipped (upstream lookup limit reached): %s %s", qname, qtype)
		return
	case o.shared:
		// A client miss for the same name is asking the upstreams right
		// now; its lookup stores what it gets.
		r.stats.RecordRefresh(stats.RefreshShared)
		r.stats.RecordSaved(r.gate.resolver.Upstreams())
		r.logger.Debugf("Cache background-refresh shared a client lookup already in flight: %s %s", qname, qtype)
		return
	}
	r.stats.RecordRefresh(o.outcome)
	result := o.res
	var rcode, msg string
	switch o.outcome {
	case stats.RefreshFailed:
		r.logger.Debugf("Cache background-refresh failed (no response): %s %s", qname, qtype)
		return
	case stats.RefreshSkipped:
		r.logger.Debugf("Cache background-refresh skipped (not cacheable): %s %s", qname, qtype)
		return
	case stats.RefreshBlocked:
		r.logger.Debugf("Cache background-refresh: %s %s is now blocked, updating cache", qname, qtype)
		if !r.logger.IsJSONEnabled() {
			return
		}
		rcode = dns.RcodeToString[dnsmsg.MakeBlockedResponse(query, r.gate.cfg.Blocking.Reply(clientBlockedTTL(r.gate.cfg)), result.BlockedByName).Rcode]
		msg = qname + " " + qtype + " -> background-refresh blocked by " + blockedByText(result)
	default:
		rcode = dns.RcodeToString[result.BestResponse.Rcode]
		r.logger.Debugf("Cache background-refresh success: %s %s (rcode=%s)", qname, qtype, rcode)
		msg = qname + " " + qtype + " -> background-refresh rcode=" + rcode
	}
	if r.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server", msg)
		ev.DNS.Request = buildClientInfo(query, nil)
		ev.DNS.Upstream = buildUpstreamInfos(result.Results, r.gate.resolver.SlowThreshold())
		ev.DNS.Decision = buildDecisionInfo(result, rcode, o.cached)
		r.logger.LogEvent(logging.LevelInfo, ev)
	}
}

// makeWhitelistInvalidator returns a reload callback that invalidates cache
// entries whose whitelist membership has changed.
//
//   - Whitelisted=true but no longer in whitelist: remove so next query
//     re-evaluates through normal pipeline (may be blocked by upstreams).
//   - Not whitelisted but now in whitelist: remove so next query is routed
//     to the whitelist resolver and re-cached with Whitelisted=true.
//
// Invalidation runs in a background goroutine to avoid blocking the watcher.
func makeWhitelistInvalidator(c *cache.Cache, logger *logging.Logger) func(*domainlist.DomainSet) {
	return func(newSet *domainlist.DomainSet) {
		go func() {
			n := c.InvalidateIf(func(name string, entry *cache.Entry) bool {
				isNowWhitelisted := newSet.Contains(name)
				return entry.Whitelisted != isNowWhitelisted
			})
			if n > 0 {
				logger.Infof("whitelist reload: invalidated %d cache entries whose whitelist membership changed", n)
			}
		}()
	}
}

// startListeners starts all enabled downstream protocol listeners as
// background goroutines, sending any fatal errors to errCh.
// Returns an error immediately if no listeners are enabled.
func startListeners(ctx context.Context, handler *Handler, cfg *config.Config, logger *logging.Logger, errCh chan<- error, wg *sync.WaitGroup) error {
	var serves []func(context.Context, *Handler, *config.Config, *logging.Logger) error
	if cfg.Downstream.Plain.Enabled {
		serves = append(serves, ServePlain)
	}
	if cfg.Downstream.DoT.Enabled {
		serves = append(serves, ServeDoT)
	}
	if cfg.Downstream.DoH.Enabled {
		serves = append(serves, ServeDoH)
	}

	if len(serves) == 0 {
		return fmt.Errorf("no downstream listeners enabled. Enable at least one of: plain, dot, doh")
	}
	if n, want := handler.conns.maxTotal, cfg.Downstream.Limits.MaxConnections; n != want {
		configured := "no limit"
		if want > 0 {
			configured = strconv.Itoa(want)
		}
		logger.Infof("Client connection limit is %d, to fit the process file-descriptor limit (downstream.limits.max_connections: %s)",
			n, configured)
	}

	for _, serve := range serves {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serve(ctx, handler, cfg, logger); err != nil {
				errCh <- err
			}
		}()
	}
	return nil
}

// Run starts all configured downstream listeners and blocks until
// a shutdown signal is received.
func Run(cfg *config.Config, logger *logging.Logger) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-sigCh:
			logger.Infof("Received signal %v, shutting down...", sig)
			cancel()
		case <-ctx.Done():
		}
	}()

	return RunContext(ctx, cfg, logger)
}

// RunContext starts all configured downstream listeners and blocks until
// ctx is cancelled or a fatal listener error occurs.
// Callers that need to drive shutdown from outside the process (e.g. the
// Windows Service Control Manager) should use this variant and cancel ctx
// when a stop request is received.
func RunContext(ctx context.Context, cfg *config.Config, logger *logging.Logger) error {
	// Size the per-upstream connection pools before any client is built. A cap
	// below the widest burst of concurrent queries re-handshakes the excess on
	// every burst, so this is a bandwidth setting, not a memory one.
	upstream.SetMaxIdleConns(cfg.UpstreamSettings.MaxIdleConns)

	// Create upstream resolver
	resolver, err := upstream.NewResolver(cfg, logger)
	if err != nil {
		return fmt.Errorf("create upstream resolver: %w", err)
	}
	// Upstream transports pool connections; release them on shutdown.
	defer resolver.Close()

	// Create whitelist resolver (nil when disabled)
	wlBootstrapIPs := upstream.ParseBootstrapDNSAddrs(cfg.UpstreamSettings.BootstrapDNS)
	wlIPFamily := cfg.UpstreamSettings.BootstrapIPFamily
	if wlIPFamily == "" {
		wlIPFamily = "auto"
	}
	var wlTLS upstream.TLSOptions
	if cfg.Whitelist.Enabled && cfg.Whitelist.ResolverProtocol != "udp" {
		if wlTLS, err = upstream.NewTLSOptions(cfg.WhitelistTLS()); err != nil {
			return fmt.Errorf("create whitelist resolver: tls: %w", err)
		}
	}
	wlResolver, err := upstream.NewWhitelistResolver(&cfg.Whitelist, edns.NewMiddleware(cfg), wlTLS, wlBootstrapIPs, wlIPFamily, cfg.UpstreamSettings.UpstreamTTL, cfg.Cache.RenewPercent, logger)
	if err != nil {
		return fmt.Errorf("create whitelist resolver: %w", err)
	}

	// Create blacklist (nil when disabled)
	blacklist := newBlacklist(&cfg.Blacklist, logger)

	// The handler checks cfg.Cache.Enabled before every Get and Put, so a
	// disabled cache is simply never used.
	c := cache.New(
		cfg.Cache.MaxEntries,
		cfg.Cache.BlockedTTL,
		cfg.Cache.MinTTL,
		cfg.Cache.RenewPercent,
	)
	// cache.max_entry_bytes and cache.max_bytes bound its memory in bytes.
	c.SetSizeLimits(cfg.Cache.MaxEntryBytes, cfg.Cache.EffectiveMaxBytes())

	handler := NewHandler(resolver, wlResolver, blacklist, c, logger, cfg)

	// Set up background cache refresh when renew_percent > 0.
	if cfg.Cache.Enabled && cfg.Cache.RenewPercent > 0 {
		c.SetRefreshFunc(handler.refreshFunc())
	}

	// When the whitelist hot-reloads, invalidate cache entries whose whitelist
	// membership changed so that the next query picks the correct resolution
	// path (whitelist resolver vs. blocking upstreams).
	if wlResolver != nil {
		wlResolver.OnListReload(makeWhitelistInvalidator(c, logger))
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Statistics: a report at shutdown, on SIGUSR1 and, when set, at a fixed
	// interval.
	reporter := newStatsReporter(handler, c, cfg, logger)
	stopStatsSignal := notifyStatsSignal(func() { reporter.log("signal") })
	defer stopStatsSignal()
	if cfg.Logging.StatsInterval > 0 {
		go reporter.every(ctx, time.Duration(cfg.Logging.StatsInterval)*time.Second)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	if err := startListeners(ctx, handler, cfg, logger, errCh, &wg); err != nil {
		return err
	}

	logger.Infof("DNSieve server started. Waiting for queries...")
	if statsSignalName != "" {
		logger.Debugf("Statistics: send %s for a report (e.g. docker kill --signal=USR1 <container>)", statsSignalName)
	}

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
		cancel()
	}

	wg.Wait()
	reporter.log("shutdown")
	stopListWatchers(wlResolver, blacklist)
	if runErr != nil {
		return runErr
	}
	logger.Infof("DNSieve server stopped.")
	return nil
}

// newBlacklist creates and loads a DomainList for the blacklist config.
// Returns nil when blacklisting is disabled.
func newBlacklist(cfg *config.BlacklistConfig, logger *logging.Logger) *domainlist.DomainList {
	if !cfg.Enabled {
		return nil
	}
	bl := domainlist.NewDomainList("blacklist", domainlist.ModeBlock, cfg.ListFiles)
	count, invalid, dedup, loadErr := bl.Load(logger.Debugf)
	upstream.LogListLoadResult(upstream.BlacklistReport, cfg.ListFiles, count, invalid, dedup, loadErr, logger)

	if cfg.ListTTL > 0 {
		bl.StartWatcher(cfg.ListTTL, logger.Infof, logger.Warnf, logger.Debugf)
		logger.Infof("Blacklist: file watcher started (check interval: %ds)", cfg.ListTTL)
	}
	return bl
}

// stopListWatchers stops background file watchers for whitelist and blacklist.
func stopListWatchers(wl *upstream.WhitelistResolver, bl *domainlist.DomainList) {
	if wl != nil {
		wl.Stop()
	}
	if bl != nil {
		bl.Stop()
	}
}

// refreshQueryInfo extracts the query name and type string for logging.
// Returns empty strings if the query has no question section.
func refreshQueryInfo(query *dns.Msg) (qname, qtype string) {
	if len(query.Question) == 0 {
		return "", ""
	}
	return normalizeQueryName(query.Question[0].Header().Name),
		dns.TypeToString[dns.RRToType(query.Question[0])]
}
