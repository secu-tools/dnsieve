// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package stats collects DNSieve's runtime statistics: how queries were
// answered, cache effectiveness, upstream traffic and response times. Every
// counter is atomic, so recording costs a few nanoseconds on the query path
// and needs no lock. A Report is a point-in-time snapshot, written to the log
// at shutdown, on SIGUSR1 and, optionally, at a fixed interval.
package stats

import (
	"sort"
	"sync/atomic"
	"time"
)

// Outcome is how DNSieve answered one client query.
type Outcome int

// The outcomes of a client query. Every query handled gets exactly one.
const (
	// OutcomeRejected is a query refused before processing (FORMERR, NOTIMP,
	// BADVERS).
	OutcomeRejected Outcome = iota
	// OutcomeDDR is a Discovery of Designated Resolvers answer (RFC 9461).
	OutcomeDDR
	// OutcomeLocal is a special-use or locally served name answered without
	// any upstream (RFC 6303, RFC 6761; see package localzone).
	OutcomeLocal
	// OutcomeWhitelistCached is a whitelisted name answered from the cache.
	OutcomeWhitelistCached
	// OutcomeWhitelistResolved is a whitelisted name sent to the whitelist
	// resolver (its answer, or SERVFAIL when it failed).
	OutcomeWhitelistResolved
	// OutcomeBlacklisted is a name blocked by the local blacklist.
	OutcomeBlacklisted
	// OutcomeCached is an answer served from the cache.
	OutcomeCached
	// OutcomeCachedBlocked is a blocked reply served from the cache.
	OutcomeCachedBlocked
	// OutcomeUpstream is an answer from the upstreams.
	OutcomeUpstream
	// OutcomeUpstreamBlocked is a block signalled by an upstream.
	OutcomeUpstreamBlocked
	// OutcomeUpstreamFailed is a SERVFAIL because no upstream answered.
	OutcomeUpstreamFailed
	// OutcomeStale is an expired cache entry served because the upstreams
	// could not answer in time (RFC 8767 serve-stale).
	OutcomeStale
	// OutcomeStaleBlocked is an expired blocked reply served the same way.
	OutcomeStaleBlocked
	// OutcomeNameBlocked is a block of another record type of the name,
	// applied from the cache without asking the upstreams
	// (blocking.block_all_types).
	OutcomeNameBlocked
	// OutcomeNameBlockedWait is the same, taken from a lookup of another
	// record type of the name in flight (blocking.wait_for_same_name).
	OutcomeNameBlockedWait
	// OutcomeTurnedAway is a SERVFAIL because the upstream lookup limit
	// (upstream_settings.max_concurrent_lookups) was reached and no stale
	// answer was available.
	OutcomeTurnedAway
	// OutcomeRecentFailure is a SERVFAIL sent without asking the upstreams:
	// the same lookup failed moments ago (cache.failure_ttl).
	OutcomeRecentFailure

	numOutcomes
)

// IsCacheHit reports whether the outcome was answered from the cache.
func (o Outcome) IsCacheHit() bool {
	return o == OutcomeCached || o == OutcomeCachedBlocked || o == OutcomeNameBlocked || o == OutcomeWhitelistCached
}

// IsCacheMiss reports whether the outcome needed an upstream or the
// whitelist resolver: a query the cache could have answered but did not.
// A stale answer counts as a miss: the cache had no fresh answer, and the
// upstreams were asked (or had just failed).
func (o Outcome) IsCacheMiss() bool {
	switch o {
	case OutcomeUpstream, OutcomeUpstreamBlocked, OutcomeUpstreamFailed, OutcomeWhitelistResolved,
		OutcomeStale, OutcomeStaleBlocked, OutcomeTurnedAway, OutcomeRecentFailure:
		return true
	}
	return false
}

// Protocol is the downstream transport a client query arrived on.
type Protocol int

// The downstream transports.
const (
	ProtoUDP Protocol = iota
	ProtoTCP
	ProtoDoT
	ProtoDoH

	numProtocols
)

// protocolNames name the Protocol buckets, in order, in the report.
var protocolNames = [numProtocols]string{"udp", "tcp", "dot", "doh"}

// numRcodes covers every assigned response code that fits a DNS header
// (0-15); extended codes are counted with the last one.
const numRcodes = 16

// Collector holds DNSieve's query-path counters. The zero value is not
// usable; create one with New. All methods are safe for concurrent use, and
// a nil *Collector ignores every call, so tests and tools can omit it.
type Collector struct {
	start time.Time

	// Totals (queries, cache hits, upstream answers) are summed from
	// outcomes when read, so each query costs as few shared writes as
	// possible.
	outcomes  [numOutcomes]atomic.Uint64
	rcodes    [numRcodes]atomic.Uint64
	protocols [numProtocols]atomic.Uint64

	latency     histogram
	latNS       atomic.Uint64 // every query, for the average
	cacheLatNS  atomic.Uint64
	upstreamNS  atomic.Uint64
	upstreamMax atomic.Uint64 // slowest upstream-answered query, in ns

	// Upstream traffic.
	fanOuts       atomic.Uint64 // fan-outs run (client misses and refreshes)
	sharedFanOuts atomic.Uint64 // client misses that joined a fan-out in flight
	sharedWL      atomic.Uint64 // whitelist misses that joined a query in flight
	saved         atomic.Uint64 // upstream queries avoided by cache hits and sharing
	turnedAway    atomic.Uint64 // lookups not started: the lookup limit was reached
	peakLookups   atomic.Uint64 // most upstream lookups in flight at once

	// Whitelist resolver.
	wlQueries atomic.Uint64
	wlErrors  atomic.Uint64
	wlNS      atomic.Uint64

	// Background refresh outcomes, by RefreshResult.
	refresh [numRefreshResults]atomic.Uint64
}

// New returns a Collector whose uptime starts now.
func New() *Collector {
	return &Collector{start: time.Now()}
}

// RecordQuery records one client query: how it was answered, the response
// code sent and the time DNSieve took to produce the reply.
func (c *Collector) RecordQuery(o Outcome, rcode int, d time.Duration) {
	if c == nil || o < 0 || o >= numOutcomes {
		return
	}
	c.outcomes[o].Add(1)
	if rcode < 0 {
		rcode = 0
	}
	if rcode >= numRcodes {
		rcode = numRcodes - 1
	}
	c.rcodes[rcode].Add(1)
	c.latency.observe(d)
	ns := uint64(max(d, 0))
	c.latNS.Add(ns)
	switch {
	case o.IsCacheHit():
		c.cacheLatNS.Add(ns)
	case o.isUpstream():
		c.upstreamNS.Add(ns)
		AtomicMax(&c.upstreamMax, ns)
	}
}

// isUpstream reports whether o is an answer the upstreams were asked for.
func (o Outcome) isUpstream() bool {
	return o == OutcomeUpstream || o == OutcomeUpstreamBlocked || o == OutcomeUpstreamFailed
}

// count sums the outcome counters o matches.
func (c *Collector) count(match func(Outcome) bool) uint64 {
	var n uint64
	for o := Outcome(0); o < numOutcomes; o++ {
		if match(o) {
			n += c.outcomes[o].Load()
		}
	}
	return n
}

// RecordProtocol records the downstream transport of one reply.
func (c *Collector) RecordProtocol(p Protocol) {
	if c == nil || p < 0 || p >= numProtocols {
		return
	}
	c.protocols[p].Add(1)
}

// RecordFanOut records one fan-out to the upstreams.
func (c *Collector) RecordFanOut() {
	if c != nil {
		c.fanOuts.Add(1)
	}
}

// RecordSharedFanOut records a client miss that waited for a fan-out
// already in flight instead of starting its own, saving upstreams queries.
func (c *Collector) RecordSharedFanOut(upstreams int) {
	if c != nil {
		c.sharedFanOuts.Add(1)
		c.saved.Add(uint64(max(upstreams, 0)))
	}
}

// RecordSharedWhitelist records a whitelist miss that waited for a
// whitelist resolver query already in flight.
func (c *Collector) RecordSharedWhitelist() {
	if c != nil {
		c.sharedWL.Add(1)
		c.saved.Add(1)
	}
}

// RecordTurnedAway records a lookup not started because the upstream lookup
// limit was reached: a client miss, background refresh or whitelist query.
func (c *Collector) RecordTurnedAway() {
	if c != nil {
		c.turnedAway.Add(1)
	}
}

// RecordLookupsInFlight records the number of upstream lookups in flight
// just after one started, keeping the peak.
func (c *Collector) RecordLookupsInFlight(n int) {
	if c != nil && n > 0 {
		AtomicMax(&c.peakLookups, uint64(n))
	}
}

// RecordSaved records upstream queries made unnecessary by a cache hit, a
// stale answer served without asking, or a background refresh that joined a
// lookup already in flight.
func (c *Collector) RecordSaved(n int) {
	if c != nil && n > 0 {
		c.saved.Add(uint64(n))
	}
}

// RecordWhitelistQuery records one query sent to the whitelist resolver.
func (c *Collector) RecordWhitelistQuery(d time.Duration, failed bool) {
	if c == nil {
		return
	}
	c.wlQueries.Add(1)
	c.wlNS.Add(uint64(max(d, 0)))
	if failed {
		c.wlErrors.Add(1)
	}
}

// RefreshResult is how one background cache refresh ended.
type RefreshResult int

// The background refresh results.
const (
	// RefreshUpdated stored a fresh answer.
	RefreshUpdated RefreshResult = iota
	// RefreshBlocked stored a block: the name is now blocked upstream.
	RefreshBlocked
	// RefreshSkipped stored nothing: the answer was not cacheable, or the
	// upstream lookup limit was reached, so the old entry keeps serving.
	RefreshSkipped
	// RefreshFailed stored nothing: no upstream answered.
	RefreshFailed
	// RefreshShared stored nothing itself: a client miss for the same name
	// was already asking the upstreams.
	RefreshShared

	numRefreshResults
)

// RecordRefresh records the result of one background cache refresh.
func (c *Collector) RecordRefresh(r RefreshResult) {
	if c != nil && r >= 0 && r < numRefreshResults {
		c.refresh[r].Add(1)
	}
}

// AtomicMax raises a to v if v is larger.
func AtomicMax(a *atomic.Uint64, v uint64) {
	for {
		cur := a.Load()
		if v <= cur || a.CompareAndSwap(cur, v) {
			return
		}
	}
}

// histogram is a fixed log-scale latency histogram: bucket i counts
// durations below bounds[i], and the last bucket everything above. Bounds
// grow by sqrt(2) from 50us to past a minute, so a percentile read from it is
// within about 20% of the true value: plenty for a summary.
type histogram struct {
	counts [len(histBounds) + 1]atomic.Uint64
}

// histBounds are the upper bounds of the histogram buckets.
var histBounds = func() [42]time.Duration {
	var b [42]time.Duration
	v := float64(50 * time.Microsecond)
	for i := range b {
		b[i] = time.Duration(v)
		v *= 1.4142135623730951
	}
	return b
}()

func (h *histogram) observe(d time.Duration) {
	i := sort.Search(len(histBounds), func(i int) bool { return d < histBounds[i] })
	h.counts[i].Add(1)
}

// snapshot copies the bucket counts.
func (h *histogram) snapshot() []uint64 {
	out := make([]uint64, len(h.counts))
	for i := range h.counts {
		out[i] = h.counts[i].Load()
	}
	return out
}

// percentile estimates the p-th percentile (0 < p < 1) of the durations in
// counts, interpolating linearly inside the bucket it falls in. 0 when empty.
func percentile(counts []uint64, p float64) time.Duration {
	var total uint64
	for _, n := range counts {
		total += n
	}
	if total == 0 {
		return 0
	}
	rank := p * float64(total)
	var seen float64
	for i, n := range counts {
		if n == 0 {
			continue
		}
		if seen+float64(n) >= rank {
			lo := time.Duration(0)
			if i > 0 {
				lo = histBounds[i-1]
			}
			if i >= len(histBounds) {
				return lo // overflow bucket: no upper bound to interpolate to
			}
			hi := histBounds[i]
			frac := (rank - seen) / float64(n)
			return lo + time.Duration(frac*float64(hi-lo))
		}
		seen += float64(n)
	}
	return histBounds[len(histBounds)-1]
}

// RefreshCount returns how many background refreshes ended with r.
func (c *Collector) RefreshCount(r RefreshResult) uint64 {
	if c == nil || r < 0 || r >= numRefreshResults {
		return 0
	}
	return c.refresh[r].Load()
}
