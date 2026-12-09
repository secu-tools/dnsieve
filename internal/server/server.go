// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
// Package server orchestrates the DNSieve downstream listeners and
// upstream resolution pipeline.
package server

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/domainlist"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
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
	}
	// ECS "forward" mode sends the client's subnet upstream, and the answer is
	// tailored to it, so it is cached per forwarded subnet (RFC 7871 s7.3).
	if c != nil && cfg.Privacy.ECS.Mode == "forward" {
		c.SetKeyExtra(h.edns.ECSCacheKey)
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
// left (see cache.TimeLeft), 0 for a fresh one.
func (h *Handler) handleWhitelistedQuery(ctx context.Context, query *dns.Msg, qname, qtype string) (*dns.Msg, uint32) {
	if h.whitelistResolver == nil || !h.whitelistResolver.IsWhitelisted(qname) {
		return nil, 0
	}
	h.logger.Debugf("Query %s %s -> whitelisted", qname, qtype)
	if resp, left := h.checkWhitelistCache(ctx, query, qname, qtype); resp != nil {
		return resp, left
	}
	return h.resolveWhitelistUpstream(ctx, query, qname, qtype), 0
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
		// A non-whitelist entry exists (e.g. stale blocked entry not yet
		// invalidated after a whitelist reload). The whitelist always wins,
		// so we ignore it and re-query the resolver.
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
// in the cache (if enabled), and returns the response.
func (h *Handler) resolveWhitelistUpstream(ctx context.Context, query *dns.Msg, qname, qtype string) *dns.Msg {
	h.logger.Debugf("Query %s %s -> whitelisted (querying resolver)", qname, qtype)
	resp, err := h.whitelistResolver.Query(ctx, query)
	if err != nil {
		h.logger.Warnf("Whitelist resolver error for %s %s: %v", qname, qtype, err)
		resp = dnsmsg.NewReply(query)
		resp.Rcode = dns.RcodeServerFailure
		return resp
	}
	resp.ID = query.ID
	resp.RecursionAvailable = true
	// A transport error is already handled above, but the resolver can still
	// answer with a failure; caching it would pin it for min_ttl.
	cacheable := whitelistCacheable(resp)
	cached := h.cfg.Cache.Enabled && cacheable && h.cache.Put(query, resp, false, true) // whitelisted=true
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
		}
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelInfo, ev)
	}
	return resp
}

// handleBlacklistedQuery checks whether qname is blacklisted and, if so,
// returns a blocked response immediately without querying upstream.
// Returns nil when the query is not blacklisted (normal path continues).
func (h *Handler) handleBlacklistedQuery(ctx context.Context, query *dns.Msg, qname, qtype string) *dns.Msg {
	if h.blacklist == nil || !h.blacklist.Contains(qname) {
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
	if entry == nil {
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
				h.logger.Debugf("Query %s %s -> stale cache (background-refresh queued, ttl=%ds rtl=%ds)", qname, qtype, ttlSec, rtlSec)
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
	edns.DropUnsolicitedECS(query, resp)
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
//  8. If some failed -> don't cache, return best available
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
	if resp := rejectQuery(query); resp != nil {
		return resp, replyInfo{}
	}

	qname := normalizeQueryName(query.Question[0].Header().Name)
	qtype := dns.TypeToString[dns.RRToType(query.Question[0])]

	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s from client", qname, qtype)
	}

	// Step 0: DDR (RFC 9461/9462)
	if ddrResp := edns.HandleDDR(query, h.cfg); ddrResp != nil {
		h.logger.Debugf("Query %s %s -> DDR response", qname, qtype)
		return ddrResp, h.answerInfo(0)
	}

	// Step 1: Whitelist check -- bypass all blocking upstreams
	if resp, left := h.handleWhitelistedQuery(ctx, query, qname, qtype); resp != nil {
		// RFC 5001: inject proxy NSID for substitute mode even on whitelist hits.
		h.edns.HandleNSIDSubstitute(query, resp)
		h.applyClientTTLs(query, resp)
		return resp, h.answerInfo(left)
	}

	// Step 2: Blacklist check -- block immediately without upstream query
	if resp := h.handleBlacklistedQuery(ctx, query, qname, qtype); resp != nil {
		h.edns.HandleNSIDSubstitute(query, resp)
		return resp, h.blockedInfo(0)
	}

	// Step 3: Cache lookup
	if resp, entry := h.handleCacheHit(ctx, query, qname, qtype); resp != nil {
		// RFC 5001: inject proxy NSID for substitute mode even on cache hits.
		// NSID is per-client-request and must not be baked into the cached entry.
		h.edns.HandleNSIDSubstitute(query, resp)
		left := cache.TimeLeft(entry)
		if entry.Blocked {
			// Already capped at the time left by MakeCachedResponse.
			return resp, h.blockedInfo(left)
		}
		h.applyClientTTLs(query, resp)
		return resp, h.answerInfo(left)
	}

	// Step 4: Resolve via upstreams
	result := h.resolver.Resolve(ctx, query)

	if result.BestResponse == nil {
		h.logger.Warnf("All upstreams failed for %s %s", qname, qtype)
		resp := dnsmsg.NewReply(query)
		resp.Rcode = dns.RcodeServerFailure
		resp.RecursionAvailable = true
		h.logger.Debugf("Query %s %s -> final: rcode=SERVFAIL blocked=false cached=false", qname, qtype)
		if h.logger.IsJSONEnabled() {
			ev := logging.NewDNSQueryEvent(logging.LevelWarn, "server",
				qname+" "+qtype+" -> SERVFAIL (all upstreams failed)")
			ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
			ev.DNS.Upstream = buildUpstreamInfos(result.Results, h.resolver.SlowThreshold())
			ev.DNS.Decision = &logging.DecisionInfo{
				Blocked:      false,
				Cacheable:    false,
				AllResponded: false,
				RCode:        "SERVFAIL",
			}
			ev.DNS.Response = buildResponseInfo(resp)
			h.logger.LogEvent(logging.LevelWarn, ev)
		}
		// RFC 5001: substitute mode applies to every response the proxy
		// originates, including this one. Every other return path in
		// HandleQuery does this, and omitting it here made NSID depend on
		// whether the upstreams happened to answer.
		h.edns.HandleNSIDSubstitute(query, resp)
		return resp, replyInfo{}
	}

	// Step 5: If blocked, return blocked response to client.
	if result.Blocked {
		blockedResp := dnsmsg.MakeBlockedResponse(query, h.cfg.Blocking.Reply(clientBlockedTTL(h.cfg)), result.BlockedByName)
		rcode := dns.RcodeToString[blockedResp.Rcode]
		// For an early block (upstreams still pending), one upstream signalling
		// a block is sufficient to cache. For the normal path, respect
		// result.Cacheable. blocked_ttl 0 stores nothing.
		cached := h.cfg.Cache.Enabled && (result.WaitAll != nil || result.Cacheable) &&
			h.cache.Put(query, blockedResp, true, false)
		if h.logger.DebugEnabled() {
			h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=true cached=%v",
				qname, qtype, rcode, cached)
		}
		h.emitBlockedQueryEvent(ctx, query, qname, qtype, result, rcode, cached, blockedResp)
		// RFC 5001: after caching, as on every other return path.
		h.edns.HandleNSIDSubstitute(query, blockedResp)
		return blockedResp, h.blockedInfo(0)
	}

	// Steps 6-7: EDNS option filtering and DNAME synthesis (RFC 6672).
	prepareUpstreamAnswer(h.edns, query, result.BestResponse)

	// Step 8: Return best response, cache if appropriate.
	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s -> rcode=%s cacheable=%v allResponded=%v",
			qname, qtype, dns.RcodeToString[result.BestResponse.Rcode], result.Cacheable, result.AllResponded)
	}

	// Put reports whether it stored the answer (a zero lifetime is not).
	cached := h.cfg.Cache.Enabled && result.Cacheable && h.cache.Put(query, result.BestResponse, false, false)
	if h.logger.IsJSONEnabled() {
		rcode := dns.RcodeToString[result.BestResponse.Rcode]
		h.emitUpstreamQueryEvent(ctx, query, qname, qtype, result, rcode, cached, result.BestResponse)
	}
	// Step 9: NSID substitute (RFC 5001). It answers this client's request
	// only, so it runs after cache.Put: a cached copy would carry it to
	// clients that never asked, and a later hit would append a second one.
	h.edns.HandleNSIDSubstitute(query, result.BestResponse)
	result.BestResponse.ID = query.ID
	// Set RA (Recursion Available) since we perform recursive resolution for
	// clients. Required by RFC 1035 s4.1.1 for recursive servers.
	result.BestResponse.RecursionAvailable = true
	// The client TTL policy, after cache.Put has packed the upstream TTLs.
	h.applyClientTTLs(query, result.BestResponse)
	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s -> final: rcode=%s blocked=false cached=%v",
			qname, qtype, dns.RcodeToString[result.BestResponse.Rcode], cached)
	}
	return result.BestResponse, h.answerInfo(0)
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

// prepareUpstreamAnswer turns an upstream answer into one that may be cached
// and served: hop-by-hop and policy-controlled EDNS options are filtered
// (RFC 6891, 7871, 7873, 5001) and a missing DNAME-synthesized CNAME is added
// (RFC 6672). Shared by HandleQuery and the cache background refresh, so a
// refreshed entry holds exactly what a live answer would.
func prepareUpstreamAnswer(mw *edns.Middleware, query, resp *dns.Msg) {
	mw.ProcessUpstreamResponse(resp)
	edns.SynthesizeDNAME(query, resp)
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
func formErrReply(data []byte) *dns.Msg {
	q := &dns.Msg{Data: data, Options: dns.MsgOptionUnpackQuestion}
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
	resp := dnsmsg.NewReply(query)
	if len(resp.Question) > 1 {
		resp.Question = resp.Question[:1]
	}
	resp.Rcode = rcode
	return resp
}

// emitBlockedQueryEvent logs the JSON event of a blocked upstream result.
// When result.WaitAll is non-nil (early-block path) it waits in a goroutine
// for every upstream before logging; otherwise it logs at once. cached says
// whether the reply was cached.
func (h *Handler) emitBlockedQueryEvent(ctx context.Context, query *dns.Msg, qname, qtype string, result *upstream.FanOutResult, rcode string, cached bool, blockedResp *dns.Msg) {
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
			}
			ev.DNS.Response = respInfo
			h.logger.LogEvent(logging.LevelInfo, ev)
		}()
		return
	}
	h.emitUpstreamQueryEvent(ctx, query, qname, qtype, result, rcode, cached, blockedResp)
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
func (h *Handler) emitUpstreamQueryEvent(ctx context.Context, query *dns.Msg, qname, qtype string, result *upstream.FanOutResult, rcode string, cached bool, resp *dns.Msg) {
	level := logging.LevelInfo
	msg := qname + " " + qtype + " -> rcode=" + rcode
	if result.Blocked {
		msg = qname + " " + qtype + " -> blocked by " + blockedByText(result)
	}
	ev := logging.NewDNSQueryEvent(level, "server", msg)
	ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
	ev.DNS.Upstream = buildUpstreamInfos(result.Results, h.resolver.SlowThreshold())
	ev.DNS.Decision = buildDecisionInfo(result, rcode, cached)
	ev.DNS.Response = buildResponseInfo(resp)
	h.logger.LogEvent(level, ev)
}

// makeRefreshFunc returns the background-refresh callback for the cache.
// Whitelisted entries are refreshed via wlResolver (keeping Whitelisted=true).
// Normal entries fan out to all upstreams with block-consensus.
func makeRefreshFunc(
	resolver *upstream.Resolver,
	wlResolver *upstream.WhitelistResolver,
	c *cache.Cache,
	cfg *config.Config,
	logger *logging.Logger,
	timeoutDur time.Duration,
) func(*dns.Msg) {
	r := &refresher{
		resolver:   resolver,
		wlResolver: wlResolver,
		cache:      c,
		cfg:        cfg,
		logger:     logger,
		timeout:    timeoutDur,
		// Built once; ProcessUpstreamResponse only reads the privacy policy.
		mw: edns.NewMiddleware(cfg),
	}
	return r.refresh
}

// refresher holds what the cache background refresh needs.
type refresher struct {
	resolver   *upstream.Resolver
	wlResolver *upstream.WhitelistResolver
	cache      *cache.Cache
	cfg        *config.Config
	logger     *logging.Logger
	timeout    time.Duration
	mw         *edns.Middleware
}

// refresh re-resolves query and stores the result in the cache.
func (r *refresher) refresh(query *dns.Msg) {
	qname, qtype := refreshQueryInfo(query)
	r.logger.Debugf("Cache background-refresh started: %s %s", qname, qtype)

	refreshCtx, refreshCancel := context.WithTimeout(context.Background(), r.timeout)
	defer refreshCancel()

	if r.wlResolver != nil && r.wlResolver.IsWhitelisted(qname) {
		r.refreshWhitelisted(refreshCtx, query, qname, qtype)
		return
	}
	r.refreshFanOut(refreshCtx, query, qname, qtype)
}

// refreshWhitelisted refreshes a whitelisted entry via the whitelist resolver.
func (r *refresher) refreshWhitelisted(ctx context.Context, query *dns.Msg, qname, qtype string) {
	resp, err := r.wlResolver.Query(ctx, query)
	if err != nil {
		r.logger.Debugf("Cache background-refresh (whitelist) failed: %s %s: %v", qname, qtype, err)
		return
	}
	rcode := dns.RcodeToString[resp.Rcode]
	// As in resolveWhitelistUpstream: a failure would replace a good
	// entry.
	if !whitelistCacheable(resp) {
		r.logger.Debugf("Cache background-refresh (whitelist) skipped (rcode=%s): %s %s", rcode, qname, qtype)
		return
	}
	resp.ID = query.ID
	resp.RecursionAvailable = true
	r.cache.Put(query, resp, false, true)
	r.logger.Debugf("Cache background-refresh (whitelist) success: %s %s (rcode=%s)", qname, qtype, rcode)
	if r.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> background-refresh rcode="+rcode+" (whitelist resolver)")
		ev.DNS.Request = buildClientInfo(query, nil)
		ev.DNS.Decision = &logging.DecisionInfo{
			Blocked:      false,
			BlockSource:  "whitelist",
			Cacheable:    true,
			AllResponded: true,
			RCode:        rcode,
		}
		r.logger.LogEvent(logging.LevelInfo, ev)
	}
}

// refreshFanOut refreshes an entry by fanning out to every upstream.
func (r *refresher) refreshFanOut(ctx context.Context, query *dns.Msg, qname, qtype string) {
	result := r.resolver.Resolve(ctx, query)
	if result.BestResponse == nil {
		r.logger.Debugf("Cache background-refresh failed (no response): %s %s", qname, qtype)
		return
	}
	// An early block returns before every upstream has answered, so
	// Cacheable is false even though one upstream positively signalled a
	// block. HandleQuery caches that case deliberately; without the same
	// exception here a newly blocked domain is never refreshed into the
	// cache and keeps being re-resolved until the entry expires.
	if !result.Cacheable && !(result.Blocked && result.WaitAll != nil) {
		r.logger.Debugf("Cache background-refresh skipped (not cacheable): %s %s", qname, qtype)
		return
	}
	var rcode string
	if result.Blocked {
		r.logger.Debugf("Cache background-refresh: %s %s is now blocked, updating cache", qname, qtype)
		blockedResp := dnsmsg.MakeBlockedResponse(query, r.cfg.Blocking.Reply(clientBlockedTTL(r.cfg)), result.BlockedByName)
		r.cache.Put(query, blockedResp, true, false)
		rcode = dns.RcodeToString[blockedResp.Rcode]
	} else {
		rcode = dns.RcodeToString[result.BestResponse.Rcode]
		r.logger.Debugf("Cache background-refresh success: %s %s (rcode=%s)", qname, qtype, rcode)
		prepareUpstreamAnswer(r.mw, query, result.BestResponse)
		r.cache.Put(query, result.BestResponse, false, false)
	}
	if r.logger.IsJSONEnabled() {
		msg := qname + " " + qtype + " -> background-refresh rcode=" + rcode
		if result.Blocked {
			msg = qname + " " + qtype + " -> background-refresh blocked by " + blockedByText(result)
		}
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server", msg)
		ev.DNS.Request = buildClientInfo(query, nil)
		ev.DNS.Upstream = buildUpstreamInfos(result.Results, r.resolver.SlowThreshold())
		ev.DNS.Decision = buildDecisionInfo(result, rcode, true)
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

	handler := NewHandler(resolver, wlResolver, blacklist, c, logger, cfg)

	// Set up background cache refresh when renew_percent > 0.
	if cfg.Cache.Enabled && cfg.Cache.RenewPercent > 0 {
		timeoutDur := time.Duration(cfg.UpstreamSettings.TimeoutMS) * time.Millisecond
		c.SetRefreshFunc(makeRefreshFunc(resolver, wlResolver, c, cfg, logger, timeoutDur))
	}

	// When the whitelist hot-reloads, invalidate cache entries whose whitelist
	// membership changed so that the next query picks the correct resolution
	// path (whitelist resolver vs. blocking upstreams).
	if wlResolver != nil {
		wlResolver.OnListReload(makeWhitelistInvalidator(c, logger))
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	if err := startListeners(ctx, handler, cfg, logger, errCh, &wg); err != nil {
		return err
	}

	logger.Infof("DNSieve server started. Waiting for queries...")

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
		cancel()
	}

	wg.Wait()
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
