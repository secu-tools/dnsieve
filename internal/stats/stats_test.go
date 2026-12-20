// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package stats

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCount(t *testing.T) {
	cases := map[uint64]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 12345: "12,345", 1234567: "1,234,567", 100000: "100,000"}
	for n, want := range cases {
		if got := Count(n); got != want {
			t.Errorf("Count(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestFormatUptime(t *testing.T) {
	cases := map[time.Duration]string{
		45 * time.Second:                         "45s",
		12*time.Minute + 3*time.Second:           "12m 3s",
		4*time.Hour + 12*time.Minute:             "4h 12m",
		3*24*time.Hour + 4*time.Hour + time.Hour: "3d 5h 0m",
	}
	for d, want := range cases {
		if got := FormatUptime(d); got != want {
			t.Errorf("FormatUptime(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestPercentileWithinBucketError(t *testing.T) {
	var h histogram
	// 90 fast (1 ms) and 10 slow (100 ms) queries.
	for range 90 {
		h.observe(time.Millisecond)
	}
	for range 10 {
		h.observe(100 * time.Millisecond)
	}
	c := h.snapshot()
	near := func(got, want time.Duration) bool {
		return got >= want*7/10 && got <= want*13/10
	}
	if p50 := percentile(c, 0.50); !near(p50, time.Millisecond) {
		t.Errorf("p50 = %v, want about 1ms", p50)
	}
	if p99 := percentile(c, 0.99); !near(p99, 100*time.Millisecond) {
		t.Errorf("p99 = %v, want about 100ms", p99)
	}
	if got := percentile(make([]uint64, len(c)), 0.5); got != 0 {
		t.Errorf("empty percentile = %v", got)
	}
}

func TestNilCollectorIsSafe(t *testing.T) {
	var c *Collector
	c.RecordQuery(OutcomeCached, 0, time.Millisecond)
	c.RecordProtocol(ProtoUDP)
	c.RecordFanOut()
	c.RecordSharedFanOut(3)
	c.RecordSharedWhitelist()
	c.RecordSaved(2)
	c.RecordWhitelistQuery(time.Millisecond, true)
	c.RecordRefresh(RefreshUpdated)
	if c.RefreshCount(RefreshUpdated) != 0 {
		t.Fatal("nil collector counted")
	}
}

func TestReportTotals(t *testing.T) {
	c := New()
	rec := func(o Outcome, rcode, n int) {
		for range n {
			c.RecordQuery(o, rcode, 2*time.Millisecond)
		}
	}
	rec(OutcomeCached, 0, 60)
	rec(OutcomeCachedBlocked, 0, 5)
	rec(OutcomeUpstream, 0, 20)
	rec(OutcomeUpstream, 3, 5) // NXDOMAIN
	rec(OutcomeUpstreamBlocked, 0, 5)
	rec(OutcomeBlacklisted, 0, 5)
	c.RecordSaved(65 * 2)
	c.RecordSharedFanOut(2)
	c.RecordRefresh(RefreshUpdated)
	c.RecordRefresh(RefreshFailed)

	r := NewReporter(c, Sources{
		Cache: func() CacheInfo {
			return CacheInfo{Enabled: true, Entries: 40, MaxEntries: 100, Inserted: 30, Evicted: 2, Expired: 8, RefreshesStarted: 2}
		},
		Upstreams: func() []UpstreamInfo {
			return []UpstreamInfo{
				{Name: "P", Strategy: "fastest", Lookups: 10, Queries: 20, Answered: 9, Blocked: 1, Servers: []ServerInfo{
					{Name: "P", Address: "a:853", Protocol: "dot", Queries: 10},
					{Name: "P", Address: "b:853", Protocol: "dot", Queries: 10},
				}},
				{Lookups: 10, Queries: 10, Answered: 10, Servers: []ServerInfo{
					{UpstreamIndex: 1, Address: "https://dns.example/dns-query", Protocol: "doh", Queries: 10, Answered: 10},
				}},
			}
		},
	})
	rep := r.Build("signal")

	q := rep.Queries
	if q.Total != 100 || q.Blocked != 15 || q.BlockedPct != 15 {
		t.Errorf("total=%d blocked=%d (%v%%)", q.Total, q.Blocked, q.BlockedPct)
	}
	if q.ByRcode["NOERROR"] != 95 || q.ByRcode["NXDOMAIN"] != 5 {
		t.Errorf("rcodes %v", q.ByRcode)
	}
	// Hits: 60 cached + 5 cached blocks; misses: 25 upstream + 5 blocked.
	if rep.Cache.Hits != 65 || rep.Cache.Misses != 30 {
		t.Errorf("hits=%d misses=%d", rep.Cache.Hits, rep.Cache.Misses)
	}
	if rep.Cache.HitRatioPct != 68.4 {
		t.Errorf("hit ratio %v, want 68.4", rep.Cache.HitRatioPct)
	}
	if rep.Upstream.Saved != 132 || rep.Upstream.Shared != 1 || rep.Upstream.QueriesSent != 30 {
		t.Errorf("upstream %+v", rep.Upstream)
	}
	if u := rep.Upstream; len(u.Upstreams) != 2 || len(u.Servers) != 3 || u.Servers[2].UpstreamIndex != 1 {
		t.Errorf("want 2 upstreams and their 3 servers in order: %+v", u)
	}
	if rep.Refresh.Started != 2 || rep.Refresh.Updated != 1 || rep.Refresh.Failed != 1 {
		t.Errorf("refresh %+v", rep.Refresh)
	}
	if rep.Latency.AvgMS != 2 {
		t.Errorf("avg latency %v, want 2", rep.Latency.AvgMS)
	}
	if rep.Interval != nil {
		t.Error("first report has an interval section")
	}

	// The JSON form carries the documented keys.
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"hit_ratio_pct":68.4`, `"blocked_pct":15`, `"latency_ms"`, `"servers":[{"upstream_index":0,"name":"P","address":"a:853"`, `"upstreams":[{"name":"P","strategy":"fastest","lookups":10,"queries":20,`, `{"lookups":10,"queries":10,`, `"by_answer"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("JSON lacks %s: %s", key, b)
		}
	}

	// The second report covers what happened since the first.
	rec(OutcomeCached, 0, 9)
	rec(OutcomeUpstreamBlocked, 0, 1)
	rep2 := r.Build("interval")
	if rep2.Interval == nil || rep2.Interval.Queries != 10 || rep2.Interval.BlockedPct != 10 || rep2.Interval.HitRatioPct != 90 {
		t.Errorf("interval %+v", rep2.Interval)
	}
	if r.QueriesSinceLast() != 0 {
		t.Errorf("queries since last = %d", r.QueriesSinceLast())
	}
}

func TestLinesLayout(t *testing.T) {
	c := New()
	c.RecordQuery(OutcomeCached, 0, time.Millisecond)
	c.RecordQuery(OutcomeUpstream, 0, 40*time.Millisecond)
	c.RecordProtocol(ProtoUDP)
	c.RecordProtocol(ProtoDoH)
	rep := NewReporter(c, Sources{
		Cache: func() CacheInfo { return CacheInfo{Enabled: true, Entries: 1, MaxEntries: 10000} },
		Upstreams: func() []UpstreamInfo {
			return []UpstreamInfo{
				{Name: "quad9", Lookups: 1, Queries: 1, Answered: 1, Servers: []ServerInfo{
					{Name: "quad9", Address: "https://dns.quad9.net/dns-query", Protocol: "doh", Queries: 1, Answered: 1, AvgMS: 38, MaxMS: 38},
				}},
				{Name: "CF", Strategy: "adaptive", Lookups: 1200, Queries: 1260, Answered: 1190, Blocked: 7, ServFail: 1, Errors: 1, Timeouts: 1, AvgMS: 20, MaxMS: 90, Servers: []ServerInfo{
					{Name: "CF", Address: "https://cf.example/dns-query", Protocol: "doh", Queries: 1200, Blocked: 7, AvgMS: 19, MaxMS: 90, Slow: 2},
					{Name: "CF", Address: "cf.example:853", Protocol: "dot", Queries: 60, Timeouts: 3, AvgMS: 44, MaxMS: 80},
				}},
				{Strategy: "fastest", Servers: []ServerInfo{{Address: "a:853", Protocol: "dot"}, {Address: "b:853", Protocol: "dot"}, {Address: "c:853", Protocol: "dot"}}},
			}
		},
	}).Build("shutdown")
	lines := Lines(rep)

	for _, l := range lines {
		if !strings.HasPrefix(l, "stats ") {
			t.Errorf("line without the stats prefix: %q", l)
		}
		if strings.Contains(l, "\n") {
			t.Errorf("line with a newline: %q", l)
		}
	}
	text := strings.Join(lines, "\n")
	for _, want := range []string{
		"===== DNSieve statistics (shutdown, uptime",
		"stats queries    : 2 total",
		"stats cache      : hit ratio 50.0% (1 hits, 1 misses) | entries 1/10,000",
		"stats upstream 1 : quad9 https://dns.quad9.net/dns-query (doh) | 1 queries | avg 38 ms, max 38 ms\nstats upstream 2 : " +
			"CF (adaptive) | 1,200 lookups, 1,260 queries | avg 20 ms, max 90 ms | blocked 7 | servfail 1 | errors 1 | timeouts 1\n" +
			"stats server 2.1 : CF https://cf.example/dns-query (doh) | 1,200 queries | avg 19 ms, max 90 ms | blocked 7 | slow 2\n" +
			"stats server 2.2 : CF cf.example:853 (dot) | 60 queries | avg 44 ms, max 80 ms | timeouts 3\n" +
			"stats upstream 3 : a:853 and 2 more (fastest) | 0 lookups, 0 queries",
		"stats server 3.3 : c:853 (dot)",
		"stats clients    : udp 1 | doh 1",
		"stats process    : goroutines",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	// Zero counters are left out rather than printed as noise.
	if strings.Contains(text, "SERVFAIL 0") || strings.Contains(text, "timeouts 0") {
		t.Errorf("zero counters printed:\n%s", text)
	}
}

func TestLinesNoQueries(t *testing.T) {
	lines := Lines(NewReporter(New(), Sources{}).Build("shutdown"))
	if len(lines) != 2 || lines[1] != "stats no queries served yet" {
		t.Fatalf("lines = %q", lines)
	}
}

func TestCollectorConcurrent(t *testing.T) {
	c := New()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				c.RecordQuery(OutcomeUpstream, 0, time.Millisecond)
			}
		}()
	}
	wg.Wait()
	if got := NewReporter(c, Sources{}).Build("t").Queries.Total; got != 8000 {
		t.Fatalf("total = %d, want 8000", got)
	}
}

// TestConcurrentReports: reports built at the same time as each other and
// as new queries (a signal during an interval report) never count an
// interval backwards; a wrapped count would be near 2^64.
func TestConcurrentReports(t *testing.T) {
	c := New()
	r := NewReporter(c, Sources{})
	const queries = 4000
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range queries {
			c.RecordQuery(OutcomeUpstream, 0, time.Millisecond)
		}
	}()
	var seen uint64
	var mu sync.Mutex
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				if iv := r.Build("t").Interval; iv != nil {
					if iv.Queries > queries {
						t.Errorf("interval queries = %d, more than were ever sent", iv.Queries)
						return
					}
					mu.Lock()
					seen += iv.Queries
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	// Every query is counted in at most one interval.
	if seen > queries {
		t.Errorf("intervals counted %d queries, %d were sent", seen, queries)
	}
}

// TestLookupLimitStats: the upstream lookup limit's counters, in the report,
// its JSON and its text.
func TestLookupLimitStats(t *testing.T) {
	c := New()
	c.RecordQuery(OutcomeUpstream, 0, time.Millisecond)
	c.RecordQuery(OutcomeTurnedAway, 2, 0)
	c.RecordTurnedAway()
	c.RecordTurnedAway() // a refresh, say: no client query
	c.RecordLookupsInFlight(3)
	c.RecordLookupsInFlight(7)
	c.RecordLookupsInFlight(5)
	c.RecordLookupsInFlight(0)

	rep := NewReporter(c, Sources{LookupLimit: 1024}).Build("test")
	u := rep.Upstream
	if u.TurnedAway != 2 || u.PeakInFlight != 7 || u.LookupLimit != 1024 {
		t.Errorf("upstream = turned away %d, peak %d, limit %d; want 2, 7, 1024", u.TurnedAway, u.PeakInFlight, u.LookupLimit)
	}
	if rep.Queries.ByAnswer.TurnedAway != 1 || rep.Cache.Misses != 2 {
		t.Errorf("turned-away answers %d, misses %d; want 1 and 2", rep.Queries.ByAnswer.TurnedAway, rep.Cache.Misses)
	}
	if rep.Latency.UpstreamAvgMS != 1 {
		t.Errorf("upstream avg %v ms, want 1 (a turned-away query is not an upstream answer)", rep.Latency.UpstreamAvgMS)
	}

	js, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"lookup_limit":1024`, `"peak_in_flight":7`, `"turned_away":2`, `"turned_away":1`} {
		if !strings.Contains(string(js), key) {
			t.Errorf("JSON lacks %s: %s", key, js)
		}
	}

	text := strings.Join(Lines(rep), "\n")
	for _, want := range []string{"| turned away 1", "| peak 7/1,024 at once | turned away 2"} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}

	// No limit: the peak alone. No lookups: nothing.
	if got := peakText(UpstreamStats{PeakInFlight: 12}); got != "peak 12 at once" {
		t.Errorf("peak without a limit = %q", got)
	}
	if got := peakText(UpstreamStats{LookupLimit: 1024}); got != "" {
		t.Errorf("peak with no lookups = %q, want empty", got)
	}

	var nilC *Collector
	nilC.RecordTurnedAway()
	nilC.RecordLookupsInFlight(3)
}

// A block of another record type of the name counts as blocked, neither a
// cache hit nor a miss, and shows in the blocked part of the answers line.
func TestNameBlockedOutcome(t *testing.T) {
	if !OutcomeNameBlocked.IsCacheHit() || OutcomeNameBlocked.IsCacheMiss() {
		t.Error("a block of the name from the cache is a cache hit")
	}
	if OutcomeNameBlockedWait.IsCacheHit() || OutcomeNameBlockedWait.IsCacheMiss() {
		t.Error("a block taken from a lookup in flight is neither a hit nor a miss")
	}
	c := New()
	c.RecordQuery(OutcomeUpstreamBlocked, 0, time.Millisecond)
	c.RecordQuery(OutcomeNameBlocked, 0, time.Millisecond)
	c.RecordQuery(OutcomeNameBlockedWait, 0, time.Millisecond)
	rep := NewReporter(c, Sources{}).Build("test")
	if rep.Queries.ByAnswer.BlockedName != 2 || rep.Queries.Blocked != 3 {
		t.Errorf("blocked_name=%d blocked=%d, want 2 and 3", rep.Queries.ByAnswer.BlockedName, rep.Queries.Blocked)
	}
	if rep.Cache.Hits != 1 || rep.Cache.Misses != 1 {
		t.Errorf("hits=%d misses=%d, want 1 and 1", rep.Cache.Hits, rep.Cache.Misses)
	}
	joined := strings.Join(Lines(rep), "\n")
	if !strings.Contains(joined, "blocked 3 (upstream 1, name 2)") {
		t.Errorf("answers line lacks the name part:\n%s", joined)
	}
}
