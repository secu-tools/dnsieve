// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package cache

// Eviction policy: W-TinyLFU, with parts based on the Caffeine library
// (https://github.com/ben-manes/caffeine, Apache License 2.0).

import (
	"hash/maphash"
	"math/bits"
	"math/rand/v2"
	"runtime"
	"sync/atomic"
)

// Regions an entry can be in. regionNone marks an entry that has been
// removed or replaced, so a stale buffered hit on it is ignored.
const (
	regionNone uint8 = iota
	regionWindow
	regionProbation
	regionProtected
)

const (
	// percentMain is the share of max_entries outside the window.
	percentMain = 0.99
	// percentProtected is the share of the main area for the protected list.
	percentProtected = 0.80
	// admitHashDoSThreshold guards against crafted names (see admit).
	admitHashDoSThreshold = 6
)

// lfuLinks is an entry's place in the W-TinyLFU lists. Only read or written
// with Cache.mu held, except hash, which is set before the entry is
// published and never changes.
type lfuLinks struct {
	newer, older *Entry
	region       uint8
	hash         uint64 // the key's sketch hash
}

// lfuList is an LRU list: head is the most recently used entry.
type lfuList struct {
	head, tail *Entry
	len        int
}

func (l *lfuList) pushFront(e *Entry, region uint8) {
	e.lfu.region = region
	e.lfu.older, e.lfu.newer = l.head, nil
	if l.head != nil {
		l.head.lfu.newer = e
	} else {
		l.tail = e
	}
	l.head = e
	l.len++
}

func (l *lfuList) remove(e *Entry) {
	if e.lfu.newer != nil {
		e.lfu.newer.lfu.older = e.lfu.older
	} else {
		l.head = e.lfu.older
	}
	if e.lfu.older != nil {
		e.lfu.older.lfu.newer = e.lfu.newer
	} else {
		l.tail = e.lfu.newer
	}
	e.lfu.newer, e.lfu.older = nil, nil
	e.lfu.region = regionNone
	l.len--
}

func (l *lfuList) moveToFront(e *Entry) {
	if l.head != e {
		region := e.lfu.region
		l.remove(e)
		l.pushFront(e, region)
	}
}

// tinyLFU holds the eviction state of a Cache. All methods except
// recordHit must be called with Cache.mu held.
type tinyLFU struct {
	windowMax, protectedMax int
	window                  lfuList
	probation               lfuList
	protected               lfuList
	sketch                  frequencySketch
	seed                    maphash.Seed // random per cache
	hits                    readBuffer
}

func newTinyLFU(maxEntries int) tinyLFU {
	windowMax := max(1, maxEntries-int(percentMain*float64(maxEntries)))
	return tinyLFU{
		windowMax:    windowMax,
		protectedMax: int(percentProtected * float64(maxEntries-windowMax)),
		sketch:       newFrequencySketch(maxEntries),
		seed:         maphash.MakeSeed(),
		hits:         newReadBuffer(),
	}
}

// hashKey returns the sketch hash of a cache key.
func (p *tinyLFU) hashKey(key string) uint64 {
	return maphash.String(p.seed, key)
}

// list returns the list for a region.
func (p *tinyLFU) list(region uint8) *lfuList {
	switch region {
	case regionWindow:
		return &p.window
	case regionProbation:
		return &p.probation
	case regionProtected:
		return &p.protected
	}
	return nil
}

// add places a new entry in the lists. It returns the entry to consider for
// eviction if the cache is over capacity, nil if there is none.
func (p *tinyLFU) add(e *Entry) (candidate *Entry) {
	p.sketch.increment(e.lfu.hash)
	p.window.pushFront(e, regionWindow)
	if p.window.len > p.windowMax {
		candidate = p.window.tail
		p.window.remove(candidate)
		p.probation.pushFront(candidate, regionProbation)
	}
	return candidate
}

// onHit applies one cache hit to the lists.
func (p *tinyLFU) onHit(e *Entry) {
	switch e.lfu.region {
	case regionNone:
		return // removed or replaced since the hit was buffered
	case regionWindow:
		p.window.moveToFront(e)
	case regionProbation:
		p.probation.remove(e)
		p.protected.pushFront(e, regionProtected)
		for p.protected.len > p.protectedMax {
			d := p.protected.tail
			p.protected.remove(d)
			p.probation.pushFront(d, regionProbation)
		}
	case regionProtected:
		p.protected.moveToFront(e)
	}
	p.sketch.increment(e.lfu.hash)
}

// remove unlinks e from whichever list holds it.
func (p *tinyLFU) remove(e *Entry) {
	if l := p.list(e.lfu.region); l != nil {
		l.remove(e)
	}
}

// replace puts e where old was: a refreshed answer keeps its key's place.
func (p *tinyLFU) replace(old, e *Entry) {
	e.lfu = old.lfu
	l := p.list(old.lfu.region)
	if l == nil {
		return
	}
	if e.lfu.newer != nil {
		e.lfu.newer.lfu.older = e
	} else {
		l.head = e
	}
	if e.lfu.older != nil {
		e.lfu.older.lfu.newer = e
	} else {
		l.tail = e
	}
	old.lfu = lfuLinks{hash: old.lfu.hash}
}

// victim chooses the entry to evict when the cache is over capacity and no
// entry has expired. candidate is what add returned, or nil.
func (p *tinyLFU) victim(candidate *Entry) *Entry {
	if candidate != nil && candidate.lfu.region == regionProbation {
		v := p.probation.tail
		if v == candidate || p.admit(candidate, v) {
			return v
		}
		return candidate
	}
	for _, l := range []*lfuList{&p.probation, &p.protected, &p.window} {
		if l.tail != nil {
			return l.tail
		}
	}
	return nil
}

// admit reports whether candidate should replace victim in the main area.
func (p *tinyLFU) admit(candidate, victim *Entry) bool {
	cf := p.sketch.frequency(candidate.lfu.hash)
	vf := p.sketch.frequency(victim.lfu.hash)
	if cf > vf {
		return true
	}
	return cf >= admitHashDoSThreshold && rand.Uint32()&127 == 0
}

// drainHits applies the buffered cache hits.
func (p *tinyLFU) drainHits() {
	p.hits.drain(p.onHit)
}

// reset empties the lists and drops buffered hits. Every entry is unlinked, as
// remove would, so a hit buffered later for one of them is ignored.
func (p *tinyLFU) reset() {
	for _, l := range []*lfuList{&p.window, &p.probation, &p.protected} {
		for e := l.head; e != nil; {
			next := e.lfu.older
			e.lfu = lfuLinks{hash: e.lfu.hash} // regionNone
			e = next
		}
		*l = lfuList{}
	}
	p.hits.drain(func(*Entry) {})
}

// ---------------------------------------------------------------- hit buffer

// readBufferSlots is the size of one stripe.
const readBufferSlots = 16

// readStripe is one ring of buffered hits, padded to its own cache lines.
type readStripe struct {
	n     atomic.Uint32
	slots [readBufferSlots]atomic.Pointer[Entry]
	_     [64 - 4]byte
}

// readBuffer records cache hits without a lock. Hits may be dropped.
type readBuffer struct {
	stripes []readStripe
	mask    uint32
}

func newReadBuffer() readBuffer {
	n := 1 << bits.Len(uint(max(1, runtime.GOMAXPROCS(0)*2)-1))
	n = min(max(n, 4), 64)
	return readBuffer{stripes: make([]readStripe, n), mask: uint32(n - 1)}
}

// add records a hit on e. It reports whether the stripe is now full and
// should be drained.
func (b *readBuffer) add(e *Entry) (full bool) {
	if b.stripes == nil {
		return false
	}
	s := &b.stripes[rand.Uint32()&b.mask]
	for {
		n := s.n.Load()
		if n >= readBufferSlots {
			return true // full: drop this hit
		}
		if s.n.CompareAndSwap(n, n+1) {
			s.slots[n].Store(e)
			return n+1 == readBufferSlots
		}
	}
}

// drain passes every buffered hit to fn and empties the buffer. Must be
// called with Cache.mu held for writing. A hit being added concurrently may
// be lost or applied at the next drain; both are harmless.
func (b *readBuffer) drain(fn func(*Entry)) {
	for i := range b.stripes {
		s := &b.stripes[i]
		n := min(s.n.Load(), readBufferSlots)
		if n == 0 {
			continue // nothing to drain: leave the stripe's cache line alone
		}
		for j := range n {
			if e := s.slots[j].Swap(nil); e != nil {
				fn(e)
			}
		}
		s.n.Store(0)
	}
}

// ---------------------------------------------------------------- frequency sketch

// frequencySketch estimates how often a name was asked for.
type frequencySketch struct {
	table      []uint64
	blockMask  uint64
	size       int // requests counted since the last reset
	sampleSize int
}

const (
	sketchResetMask = 0x7777777777777777
	sketchOneMask   = 0x1111111111111111
)

func newFrequencySketch(maxEntries int) frequencySketch {
	words := 1 << bits.Len(uint(max(maxEntries, 256)-1))
	return frequencySketch{
		table:      make([]uint64, words),
		blockMask:  uint64(words/8 - 1),
		sampleSize: 10 * max(maxEntries, 256),
	}
}

// counter returns the word index and nibble shift of a key's i-th counter.
func (s *frequencySketch) counter(h uint64, i int) (int, uint) {
	block := (h & s.blockMask) * 8
	c := (h >> 32) * 0x31848bab
	c ^= c >> 14
	c >>= 8 * i
	return int(block) + int(c&1) + 2*i, uint((c>>1)&15) * 4
}

// increment counts one request for the key with hash h.
func (s *frequencySketch) increment(h uint64) {
	added := false
	for i := range 4 {
		w, shift := s.counter(h, i)
		if (s.table[w]>>shift)&15 < 15 {
			s.table[w] += 1 << shift
			added = true
		}
	}
	if added {
		s.size++
		if s.size >= s.sampleSize {
			s.reset()
		}
	}
}

// frequency returns the estimated number of recent requests for hash h.
func (s *frequencySketch) frequency(h uint64) int {
	f := 15
	for i := range 4 {
		w, shift := s.counter(h, i)
		f = min(f, int((s.table[w]>>shift)&15))
	}
	return f
}

// reset ages the counters.
func (s *frequencySketch) reset() {
	odd := 0
	for i, w := range s.table {
		odd += bits.OnesCount64(w & sketchOneMask)
		s.table[i] = (w >> 1) & sketchResetMask
	}
	s.size = max(0, (s.size-odd/4)/2)
}
