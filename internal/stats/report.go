// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package stats

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CacheInfo is the cache's side of a report, supplied by cache.Stats.
type CacheInfo struct {
	Enabled    bool
	Entries    int
	MaxEntries int
	// Inserted counts answers stored (new entries and replacements).
	Inserted uint64
	// Evicted counts live entries removed to make room: a sign the cache is
	// too small when it grows quickly.
	Evicted uint64
	// Expired counts entries removed after their TTL ran out, found on
	// lookup or chosen for eviction.
	Expired uint64
	// Invalidated counts entries removed by a whitelist reload
	// (cache.InvalidateIf).
	Invalidated uint64
	// RefreshesStarted counts background refreshes launched.
	RefreshesStarted uint64
}

// UpstreamInfo is one upstream's side of a report, supplied by the upstream
// resolver. It counts lookups, each once, by the answer the upstream gave;
// its servers count the queries these took.
type UpstreamInfo struct {
	Name string `json:"name,omitempty"`
	// Strategy is empty for an upstream with a single server.
	Strategy string `json:"strategy,omitempty"`
	// Lookups counts the lookups sent to the upstream, and Queries the
	// queries to its servers. The rest split the lookups by result.
	Lookups  uint64 `json:"lookups"`
	Queries  uint64 `json:"queries"`
	Answered uint64 `json:"answered"`
	Blocked  uint64 `json:"blocked"`
	ServFail uint64 `json:"servfail"`
	Errors   uint64 `json:"errors"`
	Timeouts uint64 `json:"timeouts"`
	// AvgMS and MaxMS are the time until the upstream's answer was known.
	AvgMS float64 `json:"avg_ms"`
	MaxMS float64 `json:"max_ms"`
	// Servers are listed apart in the JSON form (UpstreamStats.Servers).
	Servers []ServerInfo `json:"-"`
}

// ServerInfo is one upstream server's side of a report.
type ServerInfo struct {
	// UpstreamIndex is the zero-based index of the server's upstream.
	UpstreamIndex int `json:"upstream_index"`

	Name     string `json:"name,omitempty"`
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	// Queries counts every query sent; the rest split it by result.
	Queries  uint64 `json:"queries"`
	Answered uint64 `json:"answered"`
	Blocked  uint64 `json:"blocked"`
	ServFail uint64 `json:"servfail"`
	Errors   uint64 `json:"errors"`
	Timeouts uint64 `json:"timeouts"`
	// Slow counts replies slower than logging.slow_upstream_ms.
	Slow  uint64  `json:"slow"`
	AvgMS float64 `json:"avg_ms"`
	MaxMS float64 `json:"max_ms"`
}

// Sources supplies the parts of a report the Collector does not hold.
// Every field is optional.
type Sources struct {
	Cache func() CacheInfo
	// Upstreams returns the upstreams in priority order.
	Upstreams func() []UpstreamInfo
	// Whitelist reports whether the whitelist resolver is configured.
	Whitelist bool
	// LookupLimit is upstream_settings.max_concurrent_lookups (0 = none).
	LookupLimit int
}

// Report is a point-in-time snapshot of every statistic. It is the payload
// of the JSON "stats" log event, and Lines renders it as text.
type Report struct {
	// Reason is why the report was made: "shutdown", "signal" or "interval".
	Reason    string          `json:"reason"`
	UptimeSec int64           `json:"uptime_sec"`
	Queries   QueryStats      `json:"queries"`
	Cache     CacheStats      `json:"cache"`
	Refresh   RefreshStats    `json:"refresh"`
	Upstream  UpstreamStats   `json:"upstream"`
	Whitelist *WhitelistStats `json:"whitelist,omitempty"`
	Latency   LatencyStats    `json:"latency_ms"`
	Process   ProcessStats    `json:"process"`
	// Interval covers only the time since the previous report; nil on the
	// first one.
	Interval *IntervalStats `json:"since_last_report,omitempty"`
}

// QueryStats counts client queries.
type QueryStats struct {
	Total      uint64            `json:"total"`
	PerSecond  float64           `json:"per_second"`
	Blocked    uint64            `json:"blocked"`
	BlockedPct float64           `json:"blocked_pct"`
	ByAnswer   AnswerStats       `json:"by_answer"`
	ByRcode    map[string]uint64 `json:"by_rcode"`
	ByProtocol map[string]uint64 `json:"by_protocol"`
}

// AnswerStats splits client queries by how they were answered.
type AnswerStats struct {
	Cache           uint64 `json:"cache"`
	Upstream        uint64 `json:"upstream"`
	BlockedUpstream uint64 `json:"blocked_upstream"`
	BlockedCache    uint64 `json:"blocked_cache"`
	// BlockedName counts blocks of another record type of the name,
	// applied without asking the upstreams (blocking.block_all_types,
	// blocking.wait_for_same_name).
	BlockedName     uint64 `json:"blocked_name"`
	Blacklist       uint64 `json:"blacklist"`
	WhitelistCache  uint64 `json:"whitelist_cache"`
	WhitelistLookup uint64 `json:"whitelist_lookup"`
	UpstreamFailed  uint64 `json:"upstream_failed"`
	// Stale and BlockedStale count expired entries served because the
	// upstreams could not answer in time (RFC 8767 serve-stale).
	Stale        uint64 `json:"stale"`
	BlockedStale uint64 `json:"blocked_stale"`
	// TurnedAway counts SERVFAILs sent because the upstream lookup limit
	// was reached.
	TurnedAway uint64 `json:"turned_away"`
	// RecentFailure counts SERVFAILs sent without asking the upstreams,
	// because the same lookup had just failed (cache.failure_ttl).
	RecentFailure uint64 `json:"recent_failure"`
	Rejected      uint64 `json:"rejected"`
	DDR           uint64 `json:"ddr"`
	// Local counts special-use and locally served names answered without
	// any upstream (local_zones).
	Local uint64 `json:"local"`
}

// CacheStats describes cache effectiveness.
type CacheStats struct {
	Enabled bool `json:"enabled"`
	// Hits and Misses count client queries the cache answered, or could
	// have answered but did not (blacklist, DDR, local zone and rejected
	// queries never reach it).
	Hits        uint64  `json:"hits"`
	Misses      uint64  `json:"misses"`
	HitRatioPct float64 `json:"hit_ratio_pct"`
	Entries     int     `json:"entries"`
	MaxEntries  int     `json:"max_entries"`
	Inserted    uint64  `json:"inserted"`
	Evicted     uint64  `json:"evicted"`
	Expired     uint64  `json:"expired"`
	Invalidated uint64  `json:"invalidated"`
}

// RefreshStats describes background cache refreshes.
type RefreshStats struct {
	Started uint64 `json:"started"`
	Updated uint64 `json:"updated"`
	// NowBlocked counts refreshes that found the name newly blocked.
	NowBlocked uint64 `json:"now_blocked"`
	Skipped    uint64 `json:"skipped"`
	Failed     uint64 `json:"failed"`
	Shared     uint64 `json:"shared"`
}

// UpstreamStats describes traffic to the upstream servers.
type UpstreamStats struct {
	// FanOuts counts lookups sent to every upstream (client misses and
	// background refreshes); QueriesSent the upstream queries they made.
	FanOuts     uint64 `json:"fan_outs"`
	QueriesSent uint64 `json:"queries_sent"`
	// Shared counts client misses answered by joining a lookup already in
	// flight instead of starting their own.
	Shared uint64 `json:"shared"`
	// Saved estimates the upstream queries avoided by cache hits and by
	// shared lookups.
	Saved uint64 `json:"saved"`
	// LookupLimit is upstream_settings.max_concurrent_lookups (0 = none),
	// PeakInFlight the most lookups in flight at once, and TurnedAway the
	// lookups not started because the limit was reached (client misses,
	// refreshes and whitelist queries).
	LookupLimit  int    `json:"lookup_limit"`
	PeakInFlight uint64 `json:"peak_in_flight"`
	TurnedAway   uint64 `json:"turned_away"`
	// Upstreams has one entry per upstream, and Servers one per server of
	// all of them, both in priority order.
	Upstreams []UpstreamInfo `json:"upstreams"`
	Servers   []ServerInfo   `json:"servers"`
}

// WhitelistStats describes the whitelist resolver.
type WhitelistStats struct {
	Queries uint64  `json:"queries"`
	Shared  uint64  `json:"shared"`
	Errors  uint64  `json:"errors"`
	AvgMS   float64 `json:"avg_ms"`
}

// LatencyStats describes how long DNSieve took to produce replies, from
// receiving a parsed query to having the reply ready (network time to the
// client is not included). Percentiles are estimates (within about 20%).
type LatencyStats struct {
	AvgMS         float64 `json:"avg"`
	P50MS         float64 `json:"p50"`
	P95MS         float64 `json:"p95"`
	P99MS         float64 `json:"p99"`
	CacheAvgMS    float64 `json:"cache_avg"`
	UpstreamAvgMS float64 `json:"upstream_avg"`
	UpstreamMaxMS float64 `json:"upstream_max"`
}

// ProcessStats describes the DNSieve process.
type ProcessStats struct {
	Goroutines int     `json:"goroutines"`
	HeapMB     float64 `json:"heap_mb"`
	SysMB      float64 `json:"sys_mb"`
	GoVersion  string  `json:"go_version"`
}

// IntervalStats covers the time since the previous report.
type IntervalStats struct {
	Seconds     int64   `json:"seconds"`
	Queries     uint64  `json:"queries"`
	PerSecond   float64 `json:"per_second"`
	HitRatioPct float64 `json:"hit_ratio_pct"`
	BlockedPct  float64 `json:"blocked_pct"`
}

// Reporter builds Reports from a Collector and its Sources, remembering the
// previous report so each one can say what changed since.
type Reporter struct {
	c   *Collector
	src Sources

	// mu serializes Build (a signal, the interval timer and shutdown can
	// each ask for a report at once) and guards last: two snapshots taken
	// concurrently could otherwise record last out of order, and the next
	// interval's counts would wrap below zero.
	mu   sync.Mutex
	last struct {
		at                           time.Time
		total, hits, misses, blocked uint64
	}
}

// NewReporter returns a Reporter for c.
func NewReporter(c *Collector, src Sources) *Reporter {
	return &Reporter{c: c, src: src}
}

// QueriesSinceLast returns the client queries recorded since the previous
// report (all of them before the first).
func (r *Reporter) QueriesSinceLast() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.c.count(func(Outcome) bool { return true }) - r.last.total
}

// Build takes a snapshot. reason says why ("shutdown", "signal", "interval").
func (r *Reporter) Build(reason string) Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.c
	now := time.Now()
	uptime := now.Sub(c.start)
	rep := Report{Reason: reason, UptimeSec: int64(uptime / time.Second)}

	out := func(o Outcome) uint64 { return c.outcomes[o].Load() }
	a := AnswerStats{
		Cache:           out(OutcomeCached),
		Upstream:        out(OutcomeUpstream),
		BlockedUpstream: out(OutcomeUpstreamBlocked),
		BlockedCache:    out(OutcomeCachedBlocked),
		BlockedName:     out(OutcomeNameBlocked) + out(OutcomeNameBlockedWait),
		Blacklist:       out(OutcomeBlacklisted),
		WhitelistCache:  out(OutcomeWhitelistCached),
		WhitelistLookup: out(OutcomeWhitelistResolved),
		UpstreamFailed:  out(OutcomeUpstreamFailed),
		Stale:           out(OutcomeStale),
		BlockedStale:    out(OutcomeStaleBlocked),
		TurnedAway:      out(OutcomeTurnedAway),
		RecentFailure:   out(OutcomeRecentFailure),
		Rejected:        out(OutcomeRejected),
		DDR:             out(OutcomeDDR),
		Local:           out(OutcomeLocal),
	}
	var total, hits, misses uint64
	for o := Outcome(0); o < numOutcomes; o++ {
		n := out(o)
		total += n
		if o.IsCacheHit() {
			hits += n
		} else if o.IsCacheMiss() {
			misses += n
		}
	}
	blocked := a.blocked()

	rep.Queries = QueryStats{
		Total:      total,
		PerSecond:  rate(total, uptime),
		Blocked:    blocked,
		BlockedPct: pct(blocked, total),
		ByAnswer:   a,
		ByRcode:    map[string]uint64{},
		ByProtocol: map[string]uint64{},
	}
	for i := range c.rcodes {
		if n := c.rcodes[i].Load(); n > 0 {
			rep.Queries.ByRcode[rcodeName(i)] += n
		}
	}
	for i, name := range protocolNames {
		if n := c.protocols[i].Load(); n > 0 {
			rep.Queries.ByProtocol[name] = n
		}
	}

	var ci CacheInfo
	if r.src.Cache != nil {
		ci = r.src.Cache()
	}
	rep.Cache = CacheStats{
		Enabled:     ci.Enabled,
		Hits:        hits,
		Misses:      misses,
		HitRatioPct: pct(hits, hits+misses),
		Entries:     ci.Entries,
		MaxEntries:  ci.MaxEntries,
		Inserted:    ci.Inserted,
		Evicted:     ci.Evicted,
		Expired:     ci.Expired,
		Invalidated: ci.Invalidated,
	}
	rep.Refresh = RefreshStats{
		Started:    ci.RefreshesStarted,
		Updated:    c.refresh[RefreshUpdated].Load(),
		NowBlocked: c.refresh[RefreshBlocked].Load(),
		Skipped:    c.refresh[RefreshSkipped].Load(),
		Failed:     c.refresh[RefreshFailed].Load(),
		Shared:     c.refresh[RefreshShared].Load(),
	}

	rep.Upstream = UpstreamStats{
		FanOuts:      c.fanOuts.Load(),
		Shared:       c.sharedFanOuts.Load(),
		Saved:        c.saved.Load(),
		LookupLimit:  r.src.LookupLimit,
		PeakInFlight: c.peakLookups.Load(),
		TurnedAway:   c.turnedAway.Load(),
	}
	if r.src.Upstreams != nil {
		rep.Upstream.Upstreams = r.src.Upstreams()
	}
	for _, u := range rep.Upstream.Upstreams {
		rep.Upstream.QueriesSent += u.Queries
		rep.Upstream.Servers = append(rep.Upstream.Servers, u.Servers...)
	}
	if r.src.Whitelist {
		wq := c.wlQueries.Load()
		rep.Whitelist = &WhitelistStats{
			Queries: wq,
			Shared:  c.sharedWL.Load(),
			Errors:  c.wlErrors.Load(),
			AvgMS:   AvgMS(c.wlNS.Load(), wq),
		}
	}

	h := c.latency.snapshot()
	var latN uint64
	for _, n := range h {
		latN += n
	}
	rep.Latency = LatencyStats{
		AvgMS:         AvgMS(c.latNS.Load(), latN),
		P50MS:         MS(percentile(h, 0.50)),
		P95MS:         MS(percentile(h, 0.95)),
		P99MS:         MS(percentile(h, 0.99)),
		CacheAvgMS:    AvgMS(c.cacheLatNS.Load(), hits),
		UpstreamAvgMS: AvgMS(c.upstreamNS.Load(), c.count(Outcome.isUpstream)),
		UpstreamMaxMS: MS(time.Duration(c.upstreamMax.Load())),
	}
	if latN == 0 {
		rep.Latency = LatencyStats{}
	}

	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	rep.Process = ProcessStats{
		Goroutines: runtime.NumGoroutine(),
		HeapMB:     round1(float64(m.HeapAlloc) / (1 << 20)),
		SysMB:      round1(float64(m.Sys) / (1 << 20)),
		GoVersion:  runtime.Version(),
	}

	if !r.last.at.IsZero() {
		d := now.Sub(r.last.at)
		dt, dh, dm := total-r.last.total, hits-r.last.hits, misses-r.last.misses
		rep.Interval = &IntervalStats{
			Seconds:     int64(d / time.Second),
			Queries:     dt,
			PerSecond:   rate(dt, d),
			HitRatioPct: pct(dh, dh+dm),
			BlockedPct:  pct(blocked-r.last.blocked, dt),
		}
	}
	r.last.at, r.last.total, r.last.hits, r.last.misses, r.last.blocked = now, total, hits, misses, blocked
	return rep
}

// peakText describes the most upstream lookups in flight at once, against
// the limit when there is one.
func peakText(u UpstreamStats) string {
	if u.PeakInFlight == 0 {
		return ""
	}
	if u.LookupLimit > 0 {
		return fmt.Sprintf("peak %s/%s at once", Count(u.PeakInFlight), Count(uint64(u.LookupLimit)))
	}
	return fmt.Sprintf("peak %s at once", Count(u.PeakInFlight))
}

// labelWidth aligns the labels of the text report.
const labelWidth = 11

// Lines renders a report as text, one log line each. Docker and journald
// store every output line as its own record, so each line stands alone: it
// starts with "stats" (easy to grep) and an aligned label, and keeps to one
// topic.
func Lines(r Report) []string {
	var lines []string
	add := func(label string, parts ...string) {
		var kept []string
		for _, p := range parts {
			if p != "" {
				kept = append(kept, p)
			}
		}
		lines = append(lines, fmt.Sprintf("stats %-*s: %s", labelWidth, label, strings.Join(kept, " | ")))
	}

	lines = append(lines, fmt.Sprintf("stats ===== DNSieve statistics (%s, uptime %s) =====",
		r.Reason, FormatUptime(time.Duration(r.UptimeSec)*time.Second)))
	q := r.Queries
	if q.Total == 0 {
		lines = append(lines, "stats no queries served yet")
		return lines
	}

	add("queries",
		fmt.Sprintf("%s total (%s/s)", Count(q.Total), rateText(q.PerSecond)),
		fmt.Sprintf("blocked %s (%s)", Count(q.Blocked), pctText(q.BlockedPct)),
		nonZero("NXDOMAIN", q.ByRcode["NXDOMAIN"]),
		nonZero("SERVFAIL", q.ByRcode["SERVFAIL"]),
		nonZero("REFUSED", q.ByRcode["REFUSED"]))

	a := q.ByAnswer
	add("answers",
		"cache "+Count(a.Cache),
		"upstream "+Count(a.Upstream),
		blockedBreakdown(a),
		whitelistText(a, r.Whitelist != nil),
		nonZero("stale", a.Stale),
		nonZero("failed", a.UpstreamFailed),
		nonZero("recent failure", a.RecentFailure),
		nonZero("turned away", a.TurnedAway),
		nonZero("rejected", a.Rejected),
		nonZero("DDR", a.DDR),
		nonZero("local", a.Local))

	if !r.Cache.Enabled {
		add("cache", "disabled")
	} else {
		cs := r.Cache
		add("cache",
			fmt.Sprintf("hit ratio %s (%s hits, %s misses)", pctText(cs.HitRatioPct), Count(cs.Hits), Count(cs.Misses)),
			fmt.Sprintf("entries %s/%s", Count(uint64(cs.Entries)), Count(uint64(cs.MaxEntries))),
			"inserted "+Count(cs.Inserted),
			"evicted "+Count(cs.Evicted),
			"expired "+Count(cs.Expired),
			nonZero("invalidated", cs.Invalidated))
		rf := r.Refresh
		if rf.Started > 0 || rf.Updated+rf.NowBlocked+rf.Skipped+rf.Failed+rf.Shared > 0 {
			add("refresh",
				"started "+Count(rf.Started),
				"updated "+Count(rf.Updated),
				nonZero("now blocked", rf.NowBlocked),
				nonZero("skipped", rf.Skipped),
				nonZero("failed", rf.Failed),
				nonZero("shared", rf.Shared))
		}
	}

	u := r.Upstream
	add("upstream",
		fmt.Sprintf("%s lookups, %s queries sent", Count(u.FanOuts), Count(u.QueriesSent)),
		fmt.Sprintf("%s lookups shared", Count(u.Shared)),
		fmt.Sprintf("~%s queries saved", Count(u.Saved)),
		peakText(u),
		nonZero("turned away", u.TurnedAway))

	l := r.Latency
	add("latency",
		"avg "+msText(l.AvgMS),
		"p50 ~"+msText(l.P50MS),
		"p95 ~"+msText(l.P95MS),
		"p99 ~"+msText(l.P99MS),
		"cache avg "+msText(l.CacheAvgMS),
		"upstream avg "+msText(l.UpstreamAvgMS)+", max "+msText(l.UpstreamMaxMS))

	for i, up := range u.Upstreams {
		label := fmt.Sprintf("upstream %d", i+1)
		// With a single server, its line says everything the upstream's
		// would.
		if len(up.Servers) == 1 {
			add(label, serverParts(up.Servers[0])...)
			continue
		}
		add(label, upstreamParts(up)...)
		for k, s := range up.Servers {
			add(fmt.Sprintf("server %d.%d", i+1, k+1), serverParts(s)...)
		}
	}
	if w := r.Whitelist; w != nil && (w.Queries > 0 || w.Shared > 0) {
		add("whitelist",
			Count(w.Queries)+" queries",
			"avg "+msText(w.AvgMS),
			nonZero("shared", w.Shared),
			nonZero("errors", w.Errors))
	}

	var protos []string
	for _, p := range protocolNames {
		if n := q.ByProtocol[p]; n > 0 {
			protos = append(protos, p+" "+Count(n))
		}
	}
	if len(protos) > 0 {
		add("clients", protos...)
	}

	p := r.Process
	add("process",
		fmt.Sprintf("goroutines %d", p.Goroutines),
		fmt.Sprintf("heap %.1f MB", p.HeapMB),
		fmt.Sprintf("sys %.1f MB", p.SysMB),
		p.GoVersion)

	if iv := r.Interval; iv != nil {
		add("last "+FormatUptime(time.Duration(iv.Seconds)*time.Second),
			fmt.Sprintf("%s queries (%s/s)", Count(iv.Queries), rateText(iv.PerSecond)),
			"hit ratio "+pctText(iv.HitRatioPct),
			"blocked "+pctText(iv.BlockedPct))
	}
	return lines
}

// upstreamParts is the line of an upstream with several servers.
func upstreamParts(u UpstreamInfo) []string {
	name := u.Name
	if name == "" && len(u.Servers) > 0 {
		name = fmt.Sprintf("%s and %d more", u.Servers[0].Address, len(u.Servers)-1)
	}
	return []string{
		fmt.Sprintf("%s (%s)", name, u.Strategy),
		fmt.Sprintf("%s lookups, %s queries", Count(u.Lookups), Count(u.Queries)),
		"avg " + msText(u.AvgMS) + ", max " + msText(u.MaxMS),
		nonZero("blocked", u.Blocked),
		nonZero("servfail", u.ServFail),
		nonZero("errors", u.Errors),
		nonZero("timeouts", u.Timeouts),
	}
}

// serverParts is the line of one server. It names the server's upstream, as
// each line stands alone.
func serverParts(s ServerInfo) []string {
	name := s.Address
	if s.Name != "" && s.Name != s.Address {
		name = s.Name + " " + s.Address
	}
	return []string{
		fmt.Sprintf("%s (%s)", name, s.Protocol),
		Count(s.Queries) + " queries",
		"avg " + msText(s.AvgMS) + ", max " + msText(s.MaxMS),
		nonZero("blocked", s.Blocked),
		nonZero("servfail", s.ServFail),
		nonZero("errors", s.Errors),
		nonZero("timeouts", s.Timeouts),
		nonZero("slow", s.Slow),
	}
}

// blocked is the number of queries answered with a block.
func (a AnswerStats) blocked() uint64 {
	return a.BlockedUpstream + a.BlockedCache + a.BlockedName + a.Blacklist + a.BlockedStale
}

// blockedBreakdown is the "blocked" part of the answers line.
func blockedBreakdown(a AnswerStats) string {
	total := a.blocked()
	if total == 0 {
		return "blocked 0"
	}
	var parts []string
	if a.BlockedUpstream > 0 {
		parts = append(parts, "upstream "+Count(a.BlockedUpstream))
	}
	if a.BlockedCache > 0 {
		parts = append(parts, "cache "+Count(a.BlockedCache))
	}
	if a.BlockedName > 0 {
		parts = append(parts, "name "+Count(a.BlockedName))
	}
	if a.Blacklist > 0 {
		parts = append(parts, "blacklist "+Count(a.Blacklist))
	}
	if a.BlockedStale > 0 {
		parts = append(parts, "stale "+Count(a.BlockedStale))
	}
	return fmt.Sprintf("blocked %s (%s)", Count(total), strings.Join(parts, ", "))
}

// whitelistText is the "whitelist" part of the answers line, empty when the
// whitelist is off.
func whitelistText(a AnswerStats, enabled bool) string {
	if !enabled && a.WhitelistCache+a.WhitelistLookup == 0 {
		return ""
	}
	return fmt.Sprintf("whitelist %s (cache %s)", Count(a.WhitelistCache+a.WhitelistLookup), Count(a.WhitelistCache))
}

// nonZero renders "label n", or "" when n is 0 so the part is left out.
func nonZero(label string, n uint64) string {
	if n == 0 {
		return ""
	}
	return label + " " + Count(n)
}

// Count formats n with thousands separators: 1234567 -> "1,234,567".
func Count(n uint64) string {
	s := strconv.FormatUint(n, 10)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

// FormatUptime renders d coarsely: "3d 4h 12m", "4h 12m", "12m 3s", "45s".
func FormatUptime(d time.Duration) string {
	s := int64(d / time.Second)
	days, s := s/86400, s%86400
	hours, s := s/3600, s%3600
	mins, secs := s/60, s%60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %ds", mins, secs)
	}
	return fmt.Sprintf("%ds", secs)
}

func msText(v float64) string {
	switch {
	case v == 0:
		return "0 ms"
	case v < 0.01:
		return "<0.01 ms"
	case v < 1:
		return strconv.FormatFloat(v, 'f', 2, 64) + " ms"
	case v < 10:
		return strconv.FormatFloat(v, 'f', 1, 64) + " ms"
	}
	return Count(uint64(v+0.5)) + " ms"
}

func pctText(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) + "%" }

func rateText(v float64) string {
	if v >= 100 {
		return Count(uint64(v + 0.5))
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func pct(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return round1(float64(part) * 100 / float64(whole))
}

func rate(n uint64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return round1(float64(n) / d.Seconds())
}

// AvgMS is totalNS / n in milliseconds, as MS rounds it; 0 when n is 0.
func AvgMS(totalNS, n uint64) float64 {
	if n == 0 {
		return 0
	}
	return MS(time.Duration(totalNS / n))
}

// MS converts d to milliseconds with three decimals (microseconds), so
// cache hits, which take microseconds, do not round to 0.
func MS(d time.Duration) float64 {
	return float64(int64(d)/1000) / 1000
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

// rcodeName names a response code bucket of Collector.rcodes.
func rcodeName(i int) string {
	switch i {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	case numRcodes - 1:
		return "OTHER"
	}
	return "RCODE" + strconv.Itoa(i)
}
