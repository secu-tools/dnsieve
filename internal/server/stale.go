// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
)

// Serve-stale (RFC 8767).
//
// With cache.serve_stale on, an expired cache entry is kept for up to
// cache.stale_max_age after it expires. It is only ever a fallback: a query
// whose entry has expired still goes to the upstreams first, and gets the
// stale answer only when
//
//   - no upstream gives an answer (all fail, time out or answer with a
//     response code other than NOERROR or NXDOMAIN: RFC 8767 section 4
//     counts those as a failure to refresh),
//   - the upstreams have not answered within the client response timer
//     (cache.stale_client_timeout_ms, section 5); the lookup then carries on
//     in the background and its result is cached, or
//   - an earlier lookup for the name failed less than cache.stale_recheck
//     ago (the failure recheck timer, section 5): the upstreams are not
//     asked again until it runs out.
//
// A stale answer carries cache.stale_ttl on every record (section 4) and an
// Extended DNS Error (RFC 8914 code 3, or 19 for NXDOMAIN). It is never
// given to a query without RD (section 5) and never built from an answer
// that had a 0-second TTL (section 7).

// Why a stale answer was served, for the logs.
const (
	staleReasonFailed  = "upstreams failed"
	staleReasonTimer   = "client response timer"
	staleReasonRecheck = "recent failure"
	staleReasonLimit   = "upstream lookup limit reached"
)

// staleEntry returns the expired entry that may answer query stale, or nil.
// whitelisted says which path is asking: the whitelist path only serves an
// entry stored by the whitelist resolver, and the normal path only one that
// was not, as for fresh entries.
func (h *Handler) staleEntry(query *dns.Msg, whitelisted bool) *cache.Entry {
	if !h.cfg.Cache.Enabled || !h.cfg.Cache.ServeStale || h.cache == nil {
		return nil
	}
	// RFC 8767 section 5: with no unexpired data and RD clear, answer
	// "without consulting the cache for expired records".
	if !query.RecursionDesired {
		return nil
	}
	e := h.cache.Stale(query)
	if e == nil || e.Whitelisted != whitelisted {
		return nil
	}
	return e
}

// staleRecheck is cache.stale_recheck as a duration.
func (h *Handler) staleRecheck() time.Duration {
	return time.Duration(h.cfg.Cache.StaleRecheck) * time.Second
}

// earlyReply is a reply decided before the normal upstream path finishes,
// ready to send: a stale answer, or the SERVFAIL for a lookup that was not
// started (turned away by the upstream lookup limit, or failed moments ago).
type earlyReply struct {
	resp    *dns.Msg
	info    replyInfo
	outcome stats.Outcome
}

// serveStale builds the stale answer to query from entry. It returns nil if
// the stored answer does not unpack, and the caller then answers as it would
// have without it.
func (h *Handler) serveStale(ctx context.Context, query *dns.Msg, qname, qtype string, entry *cache.Entry, reason string) *earlyReply {
	ttl := ttlSetting(h.cfg.Cache.StaleTTL)
	resp := cache.MakeStaleResponse(query, entry, ttl)
	if resp == nil {
		h.logger.Warnf("Stale cache entry for %s %s could not be unpacked", qname, qtype)
		return nil
	}
	resp.RecursionAvailable = true
	staleSec := int64(entry.StaleFor() / time.Second)
	if h.logger.DebugEnabled() {
		h.logger.Debugf("Query %s %s -> stale answer (%s, expired %ds ago, rcode=%s, blocked=%v, ttl=%ds)",
			qname, qtype, reason, staleSec, dns.RcodeToString[resp.Rcode], entry.Blocked, ttl)
	}
	if h.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> stale answer ("+reason+")")
		ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
		ci := buildCacheInfo(entry, false)
		ci.Stale = true
		ci.StaleSec = staleSec
		ci.StaleReason = reason
		ev.DNS.Cache = ci
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelInfo, ev)
	}
	out := &earlyReply{resp: resp, info: replyInfo{emptyTTL: ttl}, outcome: stats.OutcomeStale}
	if entry.Blocked {
		out.info.blocked = true
		out.outcome = stats.OutcomeStaleBlocked
	}
	if reason == staleReasonRecheck {
		// The upstreams were not asked at all.
		upstreams := 1
		if !entry.Whitelisted && h.resolver != nil {
			upstreams = h.resolver.Upstreams()
		}
		h.stats.RecordSaved(upstreams)
	}
	return out
}

// turnedAwayReply answers query when its upstream lookup was turned away
// because max_concurrent_lookups lookups were already in flight: with the
// stale answer when there is one, else SERVFAIL. The upstreams did not fail,
// so no failure recheck window starts. The gate has already counted the
// lookup and logged a rate-limited warning.
func (h *Handler) turnedAwayReply(ctx context.Context, query *dns.Msg, qname, qtype string, stale *cache.Entry) *earlyReply {
	if stale != nil {
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonLimit); sr != nil {
			return sr
		}
	}
	return h.notAskedReply(ctx, query, qname, qtype, errTurnedAway,
		&logging.DecisionInfo{TurnedAway: true}, stats.OutcomeTurnedAway)
}

// recentFailureReply answers query when the same lookup failed so recently
// that it was not repeated (RFC 9520 section 3.2): with the stale answer when
// there is one, else SERVFAIL. saved is how many upstream queries the lookup
// would have made.
func (h *Handler) recentFailureReply(ctx context.Context, query *dns.Msg, qname, qtype string, stale *cache.Entry, saved int) *earlyReply {
	if stale != nil {
		if sr := h.serveStale(ctx, query, qname, qtype, stale, staleReasonRecheck); sr != nil {
			return sr
		}
	}
	h.stats.RecordSaved(saved)
	return h.notAskedReply(ctx, query, qname, qtype, errRecentFailure,
		&logging.DecisionInfo{RecentFailure: true}, stats.OutcomeRecentFailure)
}

// notAskedReply is the SERVFAIL for a query no upstream was asked about, for
// the given reason.
func (h *Handler) notAskedReply(ctx context.Context, query *dns.Msg, qname, qtype string, reason error, decision *logging.DecisionInfo, outcome stats.Outcome) *earlyReply {
	resp := dnsmsg.NewReply(query)
	resp.Rcode = dns.RcodeServerFailure
	resp.RecursionAvailable = true
	h.logger.Debugf("Query %s %s -> final: rcode=SERVFAIL (%v)", qname, qtype, reason)
	if h.logger.IsJSONEnabled() {
		ev := logging.NewDNSQueryEvent(logging.LevelInfo, "server",
			qname+" "+qtype+" -> SERVFAIL ("+reason.Error()+")")
		ev.DNS.Request = buildClientInfo(query, ClientMetaFrom(ctx))
		decision.RCode = "SERVFAIL"
		ev.DNS.Decision = decision
		ev.DNS.Response = buildResponseInfo(resp)
		h.logger.LogEvent(logging.LevelInfo, ev)
	}
	return &earlyReply{resp: resp, outcome: outcome}
}

// clientTimer reports whether the client response timer applies: serve-stale
// is on with a timer set, and a stale answer exists to fall back on.
func (h *Handler) clientTimer(stale *cache.Entry) bool {
	return stale != nil && h.cfg.Cache.StaleClientTimeoutMS > 0
}

// runTimed runs lookup bounded by the client response timer, which started
// when the query arrived (RFC 8767 section 5). When the timer runs out first
// it returns timedOut: the caller serves its stale answer, and the lookup
// carries on in the background and stores its result in the cache, as every
// lookup does (section 7: "continue the resolution attempt after the stale
// response has been sent, until the query resolution timeout"); late is
// then called with that result, for the logs.
//
// The lookup may outlive this query's handling, so it gets a copy of the
// query and does not follow the client's context.
func runTimed[T any](ctx context.Context, query *dns.Msg, deadline time.Time,
	lookup func(context.Context, *dns.Msg) T, late func(v T)) (v T, timedOut bool) {
	qc := dnsmsg.Clone(query)
	if qc == nil {
		return lookup(ctx, query), false
	}
	ch := make(chan T, 1)
	bg := context.WithoutCancel(ctx)
	go func() { ch <- lookup(bg, qc) }()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case v = <-ch:
		return v, false
	case <-timer.C:
		go func() { late(<-ch) }()
		return v, true
	}
}

// resolveTimed is resolveForClient bounded by the client response timer (see
// runTimed).
func (h *Handler) resolveTimed(ctx context.Context, query *dns.Msg, qname, qtype string, deadline time.Time) (fanOut, bool) {
	return runTimed(ctx, query, deadline, h.resolveForClient, func(o fanOut) {
		h.logger.Debugf("Query %s %s -> late upstream answer, after a stale reply (%s)", qname, qtype, lateCommit(o.shared, o.cached))
	})
}

// queryWhitelistTimed is queryWhitelistForClient bounded by the client
// response timer (see runTimed).
func (h *Handler) queryWhitelistTimed(ctx context.Context, query *dns.Msg, qname, qtype string, deadline time.Time) (whitelistAnswer, bool) {
	return runTimed(ctx, query, deadline, h.queryWhitelistForClient, func(a whitelistAnswer) {
		h.logger.Debugf("Query %s %s -> late whitelist resolver answer, after a stale reply (%s)", qname, qtype, lateCommit(a.shared, a.cached))
	})
}

// lateCommit says, for the logs, what became of a late answer: a lookup
// joined from another caller was stored by that caller's lookup.
func lateCommit(shared, cached bool) string {
	switch {
	case shared:
		return "joined another lookup, which stores it"
	case cached:
		return "cached"
	}
	return "not cached"
}
