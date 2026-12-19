// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package cache

import (
	"container/heap"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

// cached reports whether q has an entry, without recording a hit (Get
// would, which changes what is evicted next).
func cached(c *Cache, q *dns.Msg) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.entries[c.key(q)]
	return ok
}

// region returns the eviction list q's entry is in, regionNone if none.
func region(c *Cache, q *dns.Msg) uint8 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if e := c.entries[c.key(q)]; e != nil {
		return e.lfu.region
	}
	return regionNone
}

// drain applies buffered hits now, as the next Put would.
func drain(c *Cache) {
	c.mu.Lock()
	c.lfu.drainHits()
	c.mu.Unlock()
}

// checkQueue verifies that the eviction lists, the expiry heap and the
// entry map hold exactly the same entries, with every link consistent.
func checkQueue(t *testing.T, c *Cache) {
	t.Helper()
	c.mu.RLock()
	defer c.mu.RUnlock()
	total := 0
	for _, r := range []uint8{regionWindow, regionProbation, regionProtected} {
		l := c.lfu.list(r)
		n := 0
		var prev *Entry
		for e := l.tail; e != nil; e = e.lfu.newer {
			n++
			if n > len(c.entries) {
				t.Fatalf("region %d longer than the %d entries (or has a loop)", r, len(c.entries))
			}
			if e.lfu.older != prev {
				t.Fatalf("entry %s: older link broken", e.slot.key)
			}
			if e.lfu.region != r {
				t.Fatalf("entry %s in list %d says region %d", e.slot.key, r, e.lfu.region)
			}
			if c.entries[e.slot.key] != e {
				t.Fatalf("listed entry %s is not the cached entry for its key", e.slot.key)
			}
			if e.lfu.hash != c.lfu.hashKey(e.slot.key) {
				t.Fatalf("entry %s has the wrong sketch hash", e.slot.key)
			}
			prev = e
		}
		if prev != l.head {
			t.Fatalf("region %d: walking from the tail does not end at the head", r)
		}
		if n != l.len {
			t.Fatalf("region %d: %d linked, len says %d", r, n, l.len)
		}
		total += n
	}
	if total != len(c.entries) {
		t.Fatalf("lists hold %d entries, map has %d", total, len(c.entries))
	}
	if c.lfu.window.len > c.lfu.windowMax {
		t.Fatalf("window holds %d, max %d", c.lfu.window.len, c.lfu.windowMax)
	}
	if c.lfu.protected.len > c.lfu.protectedMax {
		t.Fatalf("protected holds %d, max %d", c.lfu.protected.len, c.lfu.protectedMax)
	}
	if len(c.expiry) != len(c.entries) {
		t.Fatalf("heap has %d slots, map has %d", len(c.expiry), len(c.entries))
	}
	for i, s := range c.expiry {
		if s.index != i || c.entries[s.key] == nil || c.entries[s.key].slot != s {
			t.Fatalf("heap slot %d (%s) out of step", i, s.key)
		}
	}
}

// expire makes q's entry expired, keeping the heap ordered.
func expire(c *Cache, q *dns.Msg) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[c.key(q)]
	e.ExpiresAt = time.Now().Add(-time.Second)
	e.slot.expiresAt = e.ExpiresAt
	heap.Fix(&c.expiry, e.slot.index)
}

func names(prefix string, n int) []*dns.Msg {
	qs := make([]*dns.Msg, n)
	for i := range qs {
		qs[i] = makeQuery(fmt.Sprintf("%s%d.example.", prefix, i), dns.TypeA)
	}
	return qs
}

func put(c *Cache, qs ...*dns.Msg) {
	for _, q := range qs {
		c.Put(q, makeResp(q, 300), false, false)
	}
}

func TestTinyLFU_RegionSizes(t *testing.T) {
	for _, tc := range []struct{ max, window, protected int }{
		{1, 1, 0},
		{3, 1, 1},
		{10, 1, 7},
		{1000, 10, 792},
		{10000, 100, 7920},
	} {
		c := New(tc.max, 3600, 1, 0)
		if c.lfu.windowMax != tc.window || c.lfu.protectedMax != tc.protected {
			t.Errorf("max %d: window %d protected %d, want %d and %d",
				tc.max, c.lfu.windowMax, c.lfu.protectedMax, tc.window, tc.protected)
		}
	}
}

// TestTinyLFU_OneOffNameDoesNotDisplace: a name asked for once leaves the
// window and loses to the main area's oldest entry, which was asked for as
// often (a tie keeps the entry already there).
func TestTinyLFU_OneOffNameDoesNotDisplace(t *testing.T) {
	c := New(4, 3600, 1, 0) // window 1, protected 2
	qs := names("n", 5)
	put(c, qs[:4]...) // window n3; probation n2 n1 n0
	if r := region(c, qs[3]); r != regionWindow {
		t.Fatalf("newest entry in region %d, want window", r)
	}
	put(c, qs[4]) // n3 leaves the window, competes with n0: tie
	if cached(c, qs[3]) {
		t.Error("one-off candidate admitted over an equally popular entry")
	}
	for _, q := range []*dns.Msg{qs[0], qs[1], qs[2], qs[4]} {
		if !cached(c, q) {
			t.Errorf("%s evicted", q.Question[0].Header().Name)
		}
	}
	if got := c.Stats().Evicted; got != 1 {
		t.Errorf("evicted = %d, want 1", got)
	}
	checkQueue(t, c)
}

// TestTinyLFU_FrequentCandidateAdmitted: a candidate asked for more often
// than the victim replaces it.
func TestTinyLFU_FrequentCandidateAdmitted(t *testing.T) {
	c := New(4, 3600, 1, 0)
	qs := names("f", 5)
	put(c, qs[:4]...) // window f3; probation f2 f1 f0
	put(c, qs[4])     // f3 out (tie with f0)
	put(c, qs[3])     // f3 again, counted twice: window f3, f4 out (tie)
	put(c, qs[4])     // f4 counted twice: window f4, f3 vs f0: 2 > 1
	if cached(c, qs[0]) {
		t.Error("victim kept although the candidate was asked for more often")
	}
	if !cached(c, qs[3]) || !cached(c, qs[4]) {
		t.Error("frequent names not cached")
	}
	checkQueue(t, c)
}

// TestTinyLFU_HitPromotesAndDemotes: a hit on probation promotes to
// protected; protected overflow demotes its oldest entry back to probation.
func TestTinyLFU_HitPromotesAndDemotes(t *testing.T) {
	c := New(10, 3600, 1, 0) // window 1, protected 7
	qs := names("p", 10)
	put(c, qs...)
	for _, q := range qs[:9] {
		if r := region(c, q); r != regionProbation {
			t.Fatalf("%s in region %d before any hit, want probation", q.Question[0].Header().Name, r)
		}
	}
	for _, q := range qs[:8] {
		if e, _ := c.Get(q); e == nil {
			t.Fatal("miss on a cached name")
		}
		drain(c) // one at a time: a drain applies stripes, not hits, in order
	}
	// p0..p7 promoted in that order; protected holds 7, so p0 went back.
	if r := region(c, qs[0]); r != regionProbation {
		t.Errorf("oldest protected entry not demoted: region %d", r)
	}
	for _, q := range qs[1:8] {
		if r := region(c, q); r != regionProtected {
			t.Errorf("%s in region %d, want protected", q.Question[0].Header().Name, r)
		}
	}
	// A window hit keeps the entry in the window.
	c.Get(qs[9])
	drain(c)
	if r := region(c, qs[9]); r != regionWindow {
		t.Errorf("window entry moved to region %d on a hit", r)
	}
	checkQueue(t, c)
}

// TestTinyLFU_ExpiredGoesFirst: an expired entry is evicted before any live
// one, even a frequently served one.
func TestTinyLFU_ExpiredGoesFirst(t *testing.T) {
	c := New(3, 3600, 1, 0)
	qs := names("x", 4)
	put(c, qs[:3]...)
	for range 5 {
		c.Get(qs[2])
	}
	drain(c)
	expire(c, qs[2])
	put(c, qs[3])
	if cached(c, qs[2]) {
		t.Error("expired entry kept")
	}
	if !cached(c, qs[0]) || !cached(c, qs[1]) {
		t.Error("a live entry was evicted while an expired one existed")
	}
	if s := c.Stats(); s.Expired != 1 || s.Evicted != 0 {
		t.Errorf("stats %+v, want 1 expired, 0 evicted", s)
	}
	checkQueue(t, c)
}

// TestTinyLFU_ReplaceKeepsPlace: a refreshed answer keeps its key's region
// and position; the old entry is detached so a buffered hit on it is
// ignored.
func TestTinyLFU_ReplaceKeepsPlace(t *testing.T) {
	c := New(10, 3600, 1, 0)
	qs := names("r", 4)
	put(c, qs...)
	c.Get(qs[1])
	drain(c)
	c.mu.RLock()
	old := c.entries[c.key(qs[1])]
	c.mu.RUnlock()
	c.Get(qs[1]) // buffered hit on the entry about to be replaced
	c.Put(qs[1], makeResp(qs[1], 900), false, false)
	if r := region(c, qs[1]); r != regionProtected {
		t.Errorf("replaced entry in region %d, want protected", r)
	}
	if old.lfu.region != regionNone || old.lfu.newer != nil || old.lfu.older != nil {
		t.Error("replaced entry still linked")
	}
	c.lfu.hits.add(old) // a hit buffered just before the replace
	drain(c)
	if r := region(c, qs[1]); r != regionProtected {
		t.Errorf("stale hit moved the new entry to region %d", r)
	}
	checkQueue(t, c)
}

// TestTinyLFU_RemovedEntriesLeaveNoTrace: invalidating entries in every
// region, with hits on them still buffered, leaves every structure intact.
func TestTinyLFU_RemovedEntriesLeaveNoTrace(t *testing.T) {
	c := New(10, 3600, 1, 0)
	qs := names("d", 10)
	put(c, qs...)
	c.Get(qs[0])
	drain(c) // d0 protected, d1..d8 probation, d9 window
	for _, q := range qs {
		c.Get(q) // buffered
	}
	n := c.InvalidateIf(func(name string, _ *Entry) bool {
		return name == "d0.example." || name == "d4.example." || name == "d9.example."
	})
	if n != 3 {
		t.Fatalf("invalidated %d, want 3", n)
	}
	checkQueue(t, c)
	put(c, names("e", 6)...) // drains the stale hits, then evicts as needed
	if c.Len() != 10 {
		t.Errorf("Len %d, want 10", c.Len())
	}
	checkQueue(t, c)

	c.Flush()
	checkQueue(t, c)
	if c.Len() != 0 || c.lfu.window.len+c.lfu.probation.len+c.lfu.protected.len != 0 {
		t.Error("Flush left entries behind")
	}
}

// TestTinyLFU_HitAfterFlushIgnored: a lookup that found an entry before a
// Flush may buffer its hit after it. That hit must be ignored, not applied to
// the emptied lists through the flushed entry's old links.
func TestTinyLFU_HitAfterFlushIgnored(t *testing.T) {
	c := New(10, 3600, 1, 0)
	qs := names("f", 10)
	put(c, qs...)
	c.Get(qs[0])
	drain(c) // f0 protected, the rest in probation and the window
	c.mu.RLock()
	found := []*Entry{c.entries[c.key(qs[0])], c.entries[c.key(qs[5])], c.entries[c.key(qs[9])]}
	c.mu.RUnlock()

	c.Flush()
	for _, e := range found {
		if e.lfu.region != regionNone || e.lfu.newer != nil || e.lfu.older != nil {
			t.Fatalf("flushed entry %s still linked: %+v", e.slot.key, e.lfu)
		}
		c.lfu.hits.add(e) // as Get does after its lookup
	}
	put(c, names("g", 12)...) // drains the hits, then evicts as needed
	checkQueue(t, c)
	if c.Len() != 10 {
		t.Errorf("Len %d, want 10", c.Len())
	}
}

// TestTinyLFU_PopularNamesSurviveOneOffNames pins why DNSieve uses
// W-TinyLFU: a steady stream of names asked for once (tracker subdomains,
// cached as blocked replies for a day) must not push out the short-TTL
// names clients keep asking for. Closest-to-expiry eviction, used before,
// evicted exactly those popular names first.
func TestTinyLFU_PopularNamesSurviveOneOffNames(t *testing.T) {
	c := New(100, 86400, 1, 0)
	popular := names("popular", 50)
	oneOff := names("tracker", 5000)

	hits, lookups := 0, 0
	next := 0
	for round := range 100 {
		for _, q := range popular {
			if e, _ := c.Get(q); e != nil {
				if round >= 10 {
					hits++
				}
			} else {
				c.Put(q, makeResp(q, 60), false, false)
			}
			if round >= 10 {
				lookups++
			}
		}
		for range 50 {
			q := oneOff[next%len(oneOff)]
			next++
			c.Put(q, makeResp(q, 300), true, false) // blocked: kept for a day
		}
	}
	if ratio := float64(hits) / float64(lookups); ratio < 0.95 {
		t.Fatalf("popular names hit ratio %.2f, want at least 0.95", ratio)
	}
	checkQueue(t, c)
}

// TestTinyLFU_HashDoSAdmission: a rejected candidate with a moderate
// estimate is still admitted about 1 time in 128; below the threshold never.
func TestTinyLFU_HashDoSAdmission(t *testing.T) {
	p := newTinyLFU(1000)
	cand, vict := &Entry{}, &Entry{}
	cand.lfu.hash, vict.lfu.hash = p.hashKey("candidate"), p.hashKey("victim")
	for range 15 {
		p.sketch.increment(vict.lfu.hash)
	}
	for range admitHashDoSThreshold - 1 {
		p.sketch.increment(cand.lfu.hash)
	}
	const trials = 128_000
	count := func() int {
		n := 0
		for range trials {
			if p.admit(cand, vict) {
				n++
			}
		}
		return n
	}
	if n := count(); n != 0 {
		t.Fatalf("below the threshold: admitted %d times, want 0", n)
	}
	p.sketch.increment(cand.lfu.hash)
	if n := count(); n < 700 || n > 1300 {
		t.Fatalf("at the threshold: admitted %d of %d, want about %d", n, trials, trials/128)
	}
}

func TestFrequencySketch(t *testing.T) {
	s := newFrequencySketch(1000)
	if len(s.table) != 1024 || s.sampleSize != 10_000 {
		t.Fatalf("table %d words, sample %d; want 1024 and 10000", len(s.table), s.sampleSize)
	}
	seed := newTinyLFU(1)
	a, b := seed.hashKey("a.example."), seed.hashKey("b.example.")
	for range 3 {
		s.increment(a)
	}
	if f := s.frequency(a); f != 3 {
		t.Errorf("frequency(a) = %d, want 3", f)
	}
	if f := s.frequency(b); f != 0 {
		t.Errorf("frequency(b) = %d, want 0 (a collision on all four counters is unlikely)", f)
	}
	for range 40 {
		s.increment(a)
	}
	if f := s.frequency(a); f != 15 {
		t.Errorf("frequency(a) = %d, want 15 (4-bit counters saturate)", f)
	}

	// Each counter goes 15 -> 7 when halved. Only increments that changed a
	// counter count toward the sample, so a has added 15.
	s.reset()
	if f := s.frequency(a); f != 7 {
		t.Errorf("after reset frequency(a) = %d, want 7", f)
	}
	if s.size != (15-1)/2 {
		t.Errorf("after reset size = %d, want %d (4 odd counters corrected)", s.size, (15-1)/2)
	}
}

// TestFrequencySketch_AgesAfterSample: after sampleSize counted requests
// every counter is halved, so old popularity fades.
func TestFrequencySketch_AgesAfterSample(t *testing.T) {
	s := newFrequencySketch(256)
	p := newTinyLFU(1)
	old := p.hashKey("old.example.")
	for range 12 {
		s.increment(old)
	}
	before := s.frequency(old)
	for i := 0; i < 10*s.sampleSize; i++ {
		size := s.size
		s.increment(p.hashKey(fmt.Sprintf("n%d.example.", i)))
		if s.size < size {
			break // halved
		}
		before = s.frequency(old) // other names may share some counters
	}
	if f := s.frequency(old); f != before/2 {
		t.Fatalf("frequency %d before halving, %d after; want %d", before, f, before/2)
	}
	if before < 12 {
		t.Fatalf("frequency %d before halving, want at least 12", before)
	}
}

func TestReadBuffer(t *testing.T) {
	b := readBuffer{stripes: make([]readStripe, 1)}
	es := make([]*Entry, readBufferSlots+1)
	for i := range es {
		es[i] = &Entry{}
	}
	for i, e := range es[:readBufferSlots] {
		if full := b.add(e); full != (i == readBufferSlots-1) {
			t.Fatalf("add %d reported full=%v", i, full)
		}
	}
	if !b.add(es[readBufferSlots]) {
		t.Fatal("add to a full stripe did not report full")
	}
	var got []*Entry
	b.drain(func(e *Entry) { got = append(got, e) })
	if len(got) != readBufferSlots {
		t.Fatalf("drained %d, want %d (the extra hit is dropped)", len(got), readBufferSlots)
	}
	for i := range got {
		if got[i] != es[i] {
			t.Fatalf("drained entry %d out of order", i)
		}
	}
	got = got[:0]
	b.drain(func(e *Entry) { got = append(got, e) })
	if len(got) != 0 {
		t.Fatalf("second drain returned %d entries", len(got))
	}
	var zero readBuffer
	if zero.add(es[0]) {
		t.Fatal("a buffer with no stripes reported full")
	}
}

// TestTinyLFU_ConcurrentConsistency hammers a small cache from many
// goroutines (run with -race) and then checks every structure is intact.
func TestTinyLFU_ConcurrentConsistency(t *testing.T) {
	c := New(64, 3600, 1, 0)
	qs := names("cc", 256)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(g), 1))
			for i := range 4000 {
				q := qs[r.IntN(len(qs))]
				switch {
				case i%97 == 0:
					c.InvalidateIf(func(name string, _ *Entry) bool { return len(name)%5 == 0 })
				case i%1999 == 0:
					c.Flush()
				case r.IntN(3) == 0:
					c.Put(q, makeResp(q, 300), false, false)
				default:
					c.Get(q)
				}
			}
		}()
	}
	wg.Wait()
	drain(c)
	checkQueue(t, c)
	if c.Len() > 64 {
		t.Fatalf("Len %d over capacity", c.Len())
	}
}

// TestTinyLFU_VictimWithoutCandidate: with no entry just pushed out of the
// window, the least recently used entry goes, from probation, then
// protected, then the window.
func TestTinyLFU_VictimWithoutCandidate(t *testing.T) {
	c := New(10, 3600, 1, 0)
	qs := names("v", 3)
	put(c, qs...) // window v2; probation v1 v0
	c.Get(qs[1])
	drain(c) // v1 protected
	key := func(e *Entry) string {
		if e == nil {
			return "<nil>"
		}
		return keyDomain(e.slot.key)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, want := range []string{"v0.example.", "v1.example.", "v2.example.", "<nil>"} {
		v := c.lfu.victim(nil)
		if got := key(v); got != want {
			t.Fatalf("victim %s, want %s", got, want)
		}
		if v != nil {
			c.removeLocked(v.slot.key, v)
		}
	}
}
