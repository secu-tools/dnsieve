// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
// Package cache provides a concurrent-safe DNS response cache with TTL
// expiration and eviction for DNSieve.
// When capacity is reached, an expired entry is removed if there is one,
// otherwise a rarely used one (see tinylfu.go).
//
// With serve-stale enabled (SetServeStale, RFC 8767), an expired entry is
// kept for a while after it expires so it can answer a client when the
// upstreams cannot be reached (see Stale and MakeStaleResponse).
package cache

import (
	"container/heap"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/stats"
)

// Entry represents a single cached DNS response.
// Data holds the wire-format packed bytes for space efficiency and to
// guarantee deep copy independence when serving cached responses.
type Entry struct {
	Data        []byte // packed wire-format DNS message
	Blocked     bool
	Whitelisted bool // true if this entry was resolved via the whitelist resolver
	DNSSEC      bool // true if the stored response carries DNSSEC data (RRSIG or AD=1)
	ExpiresAt   time.Time
	InsertedAt  time.Time
	// BlockedBy, for a name's block (see PutBlockedName), names what
	// blocked it, for the EDE text of the replies built from it. A name's
	// block has no Data: each reply is built for its own record type.
	BlockedBy string

	// blockTypes, for a name's block, holds the bits (see typeBit) of the
	// record types whose lookups were blocked; 0 for every other entry.
	blockTypes uint8

	// slot is this entry's position in the expiry heap. It is only read or
	// written with Cache.mu held.
	slot *expirySlot
	// lfu is this entry's place in the eviction lists (see tinylfu.go).
	lfu lfuLinks

	// noStale marks an answer that is never served stale: one of its
	// answer or authority records had a TTL of 0, and RFC 8767 section 7
	// keeps such data unusable beyond the current transaction, "even for
	// stale fallback". It is still cached for min_ttl as a fresh answer.
	noStale bool
	// failedAt is when an attempt to refresh this entry last failed, as Unix
	// nanoseconds, 0 if none has since it was stored. It drives the RFC 8767
	// failure recheck timer (see FailedWithin).
	failedAt atomic.Int64
	// refreshedAt is when a background refresh last ended without replacing
	// this entry, as Unix nanoseconds, 0 if none has (see SetRefreshPause).
	// Unlike failedAt it says nothing about stale answers: some upstreams may
	// have answered.
	refreshedAt atomic.Int64
}

// IsExpired reports whether this entry has passed its TTL.
func (e *Entry) IsExpired() bool {
	return time.Now().After(e.ExpiresAt)
}

// FailedWithin reports whether an attempt to refresh this entry failed less
// than d ago (see Cache.MarkFailed). RFC 8767 section 5 recommends refreshing
// from failing upstreams no more often than every 30 seconds; within that
// window a stale answer is served without asking them again.
func (e *Entry) FailedWithin(d time.Duration) bool {
	return within(&e.failedAt, d)
}

// within reports whether at, in Unix nanoseconds and 0 for never, is less
// than d ago.
func within(at *atomic.Int64, d time.Duration) bool {
	t := at.Load()
	return t != 0 && d > 0 && time.Since(time.Unix(0, t)) < d
}

// StaleFor returns how long ago this entry expired, 0 if it has not.
func (e *Entry) StaleFor() time.Duration {
	if d := time.Since(e.ExpiresAt); d > 0 {
		return d
	}
	return 0
}

// MaxCacheTTL is the longest an upstream answer is cached. RFC 8767 section 4
// caps TTLs "on the order of days to weeks", recommending 604800 seconds (7
// days). A TTL with the high-order bit set is read as a large positive value
// (not 0, as RFC 2181 had it), so it is capped too.
const MaxCacheTTL = 7 * 24 * time.Hour

// expirySlot is one cache key's entry in the expiry heap.
type expirySlot struct {
	key       string
	expiresAt time.Time
	index     int
}

// expiryHeap is a min-heap of cache keys ordered by expiration time, so an
// expired entry, which eviction removes before any live one, is found in
// O(log n) instead of scanning the whole map under the write lock.
type expiryHeap []*expirySlot

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *expiryHeap) Push(x any) {
	s := x.(*expirySlot)
	s.index = len(*h)
	*h = append(*h, s)
}
func (h *expiryHeap) Pop() any {
	old := *h
	n := len(old)
	s := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return s
}

// Cache is a concurrent-safe DNS response cache.
type Cache struct {
	mu           sync.RWMutex
	entries      map[string]*Entry
	expiry       expiryHeap // every key in entries, ordered by ExpiresAt
	lfu          tinyLFU    // eviction state
	maxEntries   int
	blockedTTL   time.Duration
	minTTL       time.Duration
	renewPercent int      // % of TTL remaining that triggers background refresh (0 = disabled)
	refreshing   sync.Map // tracks keys with an in-flight background refresh
	// refreshPause is how long an entry is not refreshed again after a
	// refresh that did not replace it (see SetRefreshPause).
	refreshPause time.Duration
	// staleMaxAge is how long after expiring an entry may still be served
	// stale (RFC 8767 maximum stale timer); 0 disables serve-stale, and an
	// expired entry is then removed when it is next looked up.
	staleMaxAge time.Duration

	// maxEntryBytes is the largest answer, in wire bytes, that is stored
	// (0 = no cap); maxBytes caps the stored answers' total (0 = no cap).
	// bytes is that total now, changed with mu held. See SetSizeLimits.
	maxEntryBytes int
	maxBytes      int64
	bytes         int64

	// Counters for the statistics report (see Stats).
	inserted         atomic.Uint64
	evicted          atomic.Uint64
	expired          atomic.Uint64
	invalidated      atomic.Uint64
	refreshesStarted atomic.Uint64

	// nameBlocks counts the blocks of names stored (see PutBlockedName),
	// so lookups skip them when there are none. Changed with mu held.
	nameBlocks atomic.Int64

	// refreshFunc is called in a background goroutine when a nearly-expired
	// entry is served. The caller sets this after construction.
	refreshFunc func(query *dns.Msg)

	// keyExtra, when set, returns a segment appended to a query's cache key
	// (empty for none). Set after construction, before the cache is used.
	keyExtra func(query *dns.Msg) string
}

// New creates a new cache with the given settings.
// renewPercent is the threshold (as percentage of total TTL remaining) that
// triggers a background refresh when a client requests the entry. Set to 0
// to disable proactive refresh. Valid range: 0-99.
//
// blockedTTLSec and minTTLSec are cache.blocked_ttl and cache.min_ttl; 0 means
// no floor and no caching of blocked replies. A negative value falls back to
// the default.
func New(maxEntries int, blockedTTLSec, minTTLSec, renewPercent int) *Cache {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if blockedTTLSec < 0 {
		blockedTTLSec = 86400
	}
	if minTTLSec < 0 {
		minTTLSec = 60
	}
	return &Cache{
		entries:      make(map[string]*Entry),
		maxEntries:   maxEntries,
		blockedTTL:   time.Duration(blockedTTLSec) * time.Second,
		minTTL:       time.Duration(minTTLSec) * time.Second,
		renewPercent: renewPercent,
		lfu:          newTinyLFU(maxEntries),
	}
}

// SetServeStale enables serving stale answers (RFC 8767): an expired entry
// is kept for up to maxAge after it expires, so Stale can return it when the
// upstreams fail. 0 disables it. Call it before the cache is used.
//
// Expired entries still count toward max_entries, and eviction removes them
// before any live entry (RFC 8767 section 6 suggests "prioritizing removal of
// stale records over non-expired records during cache exhaustion").
func (c *Cache) SetServeStale(maxAge time.Duration) {
	if maxAge < 0 {
		maxAge = 0
	}
	c.staleMaxAge = maxAge
}

// staleUsable reports whether e, if expired, may still be served stale.
func (c *Cache) staleUsable(e *Entry) bool {
	return c.staleMaxAge > 0 && !e.noStale && e.StaleFor() <= c.staleMaxAge
}

// SetRefreshPause sets how long to wait before an entry's next background
// refresh when one ended without replacing the entry: the upstreams failed,
// not all of them answered, or they disagreed. The entry is served as before
// and expires when it would have. 0 means no wait. Call it before the cache
// is used.
func (c *Cache) SetRefreshPause(d time.Duration) {
	c.refreshPause = max(d, 0)
}

// SetSizeLimits bounds the cache's memory in bytes as well as in entries
// (cache.max_entry_bytes and cache.max_bytes): an answer larger than
// maxEntryBytes is not stored, and once the stored answers pass maxBytes in
// total, entries are evicted until
// they fit. Without it, anyone who controls a zone could fill every entry
// with an answer of about 64 KB. 0 means no limit for either. Call it
// before the cache is used.
func (c *Cache) SetSizeLimits(maxEntryBytes int, maxBytes int64) {
	c.maxEntryBytes = max(maxEntryBytes, 0)
	c.maxBytes = max(maxBytes, 0)
}

// SetKeyExtra sets a function whose non-empty result is appended to every
// cache key, for query properties that change the upstream's answer beyond
// the question and CD (such as a forwarded ECS subnet). Call it before the
// cache is used.
func (c *Cache) SetKeyExtra(fn func(query *dns.Msg) string) {
	c.keyExtra = fn
}

// key returns the cache key for query, including any keyExtra segment.
func (c *Cache) key(query *dns.Msg) string {
	return c.withExtra(query, cacheKey(query))
}

// withExtra appends query's keyExtra segment, if any, to the key k; "" stays
// "".
func (c *Cache) withExtra(query *dns.Msg, k string) string {
	if k != "" && c.keyExtra != nil {
		if x := c.keyExtra(query); x != "" {
			k += "/" + x
		}
	}
	return k
}

// Key returns the cache key of query: what two queries must share for one
// answer to serve both. "" for a query that is never cached (no question).
func (c *Cache) Key(query *dns.Msg) string {
	return c.key(query)
}

// SetRefreshFunc sets the callback invoked when a nearly-expired cache entry
// is served. The function is called in a new goroutine and should resolve
// the query and call Put with the fresh response.
func (c *Cache) SetRefreshFunc(fn func(query *dns.Msg)) {
	c.refreshFunc = fn
}

// cacheKey builds a canonical key from the DNS question section.
// Format: "lowername/qtype/qclass", followed by "/CD" for queries with
// checking disabled. CD=1 asks the upstream to skip DNSSEC validation, so its
// answer may be data a validating upstream would have refused with SERVFAIL;
// RFC 4035 s4.7 forbids serving it to CD=0 queries.
//
// The DO bit is not part of the key: upstreams are always asked with DO=1, so
// one entry serves both, and DNSSEC records are removed per client when the
// reply is written (dnsmsg.StripDNSSEC; RFC 3225 s3).
func cacheKey(msg *dns.Msg) string {
	if len(msg.Question) == 0 {
		return ""
	}
	q := msg.Question[0]
	qtype := dns.RRToType(q)
	var b strings.Builder
	b.WriteString(dnsmsg.LowerName(q.Header().Name))
	b.WriteByte('/')
	b.WriteString(dnsutil.TypeToString(qtype))
	b.WriteByte('/')
	b.WriteString(dnsutil.ClassToString(q.Header().Class))
	if msg.CheckingDisabled {
		b.WriteString("/CD")
	}
	return b.String()
}

// Get retrieves a cached response for the given query.
// Returns (nil, false) if not found or expired. An expired entry is removed,
// unless serve-stale is on and it may still be served stale (see Stale).
// When an entry's remaining
// TTL falls below renew_percent of its total TTL, a one-shot background
// refresh is triggered (deduplicated per key) while the current entry is
// returned. The second return value is true when a new background refresh
// goroutine was launched for this call.
// Refresh applies to both normal and blocked entries so that changes in
// block status (domain unblocked or newly blocked) are detected proactively
// rather than waiting for TTL expiry.
func (c *Cache) Get(query *dns.Msg) (*Entry, bool) {
	key := c.key(query)
	if key == "" {
		return nil, false
	}

	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()

	if !ok {
		return nil, false
	}
	if entry.IsExpired() {
		if !c.staleUsable(entry) {
			c.removeExpired(key, entry)
		}
		// Kept for the stale fallback, or removed: a miss either way.
		return nil, false
	}
	c.recordHit(entry)

	// Background refresh: trigger when remaining TTL falls below renewPercent.
	// Only one refresh goroutine is in flight per key at a time, and one that
	// did not replace the entry is not repeated within refreshPause.
	// Both blocked and non-blocked entries are eligible so that upstream
	// block-status changes are reflected before the entry expires.
	var refreshTriggered bool
	if c.renewPercent > 0 && c.refreshFunc != nil {
		lastTTL := entry.ExpiresAt.Sub(entry.InsertedAt)
		remaining := time.Until(entry.ExpiresAt)
		threshold := lastTTL * time.Duration(c.renewPercent) / 100
		if remaining > 0 && remaining < threshold && !within(&entry.refreshedAt, c.refreshPause) {
			refreshTriggered = c.triggerRefresh(key, query, entry)
		}
	}

	return entry, refreshTriggered
}

// removeExpired removes entry, found expired under key, unless another
// goroutine has replaced it since.
func (c *Cache) removeExpired(key string, entry *Entry) {
	c.mu.Lock()
	if c.entries[key] == entry {
		c.removeLocked(key, entry)
		c.expired.Add(1)
	}
	c.mu.Unlock()
}

// recordHit records a hit on entry for eviction, without waiting for the
// write lock.
func (c *Cache) recordHit(entry *Entry) {
	if c.lfu.hits.add(entry) && c.mu.TryLock() {
		c.lfu.drainHits()
		c.mu.Unlock()
	}
}

// Stale returns query's expired entry if it may still be served stale (RFC
// 8767): serve-stale is on, the entry expired no more than the maximum stale
// age ago, and none of its records had a TTL of 0. It returns nil otherwise,
// including when the entry has not expired (a fresh one is Get's).
func (c *Cache) Stale(query *dns.Msg) *Entry {
	if c.staleMaxAge <= 0 {
		return nil
	}
	key := c.key(query)
	if key == "" {
		return nil
	}
	c.mu.RLock()
	entry := c.entries[key]
	c.mu.RUnlock()
	if entry == nil || !entry.IsExpired() || !c.staleUsable(entry) {
		return nil
	}
	return entry
}

// MarkFailed records that an attempt to refresh query's entry failed: no
// upstream gave an answer (RFC 8767 section 4: a response code other than
// NOERROR or NXDOMAIN is a failure to refresh, which leaves the entry as it
// is). It starts the entry's failure recheck window (see FailedWithin). A
// later successful Put replaces the entry and so clears it.
func (c *Cache) MarkFailed(query *dns.Msg) {
	c.MarkFailedKey(c.key(query))
}

// MarkFailedKey is MarkFailed for the entry with key (see Key).
func (c *Cache) MarkFailedKey(key string) {
	if key == "" {
		return
	}
	c.mu.RLock()
	entry := c.entries[key]
	c.mu.RUnlock()
	if entry != nil {
		entry.failedAt.Store(time.Now().UnixNano())
	}
}

// triggerRefresh launches a background refresh of entry, stored under key, if
// none is already in flight. Returns true when a new goroutine was launched,
// false when a refresh was already in flight. It clones the query to avoid
// sharing the caller's pointer.
func (c *Cache) triggerRefresh(key string, query *dns.Msg, entry *Entry) bool {
	if _, loaded := c.refreshing.LoadOrStore(key, struct{}{}); loaded {
		return false // refresh already in flight for this key
	}
	queryCopy := dnsmsg.Clone(query)
	if queryCopy == nil {
		c.refreshing.Delete(key)
		return false
	}
	c.refreshesStarted.Add(1)
	go func() {
		defer c.refreshing.Delete(key)
		c.refreshFunc(queryCopy)
		c.mu.RLock()
		kept := c.entries[key] == entry
		c.mu.RUnlock()
		if kept {
			entry.refreshedAt.Store(time.Now().UnixNano())
		}
	}()
	return true
}

// Put stores a DNS response in the cache.
// blocked marks entries that represent a block signal from upstream or local rules.
// whitelisted marks entries that were resolved via the whitelist resolver.
// The TTL is computed from the response records, clamped by config limits.
//
// It reports whether the response was stored. One with a zero lifetime or over
// cache.max_entry_bytes is not, and what the key held before is removed: it is
// outdated now. An uncachable query or a message that does not pack changes
// nothing.
func (c *Cache) Put(query *dns.Msg, resp *dns.Msg, blocked bool, whitelisted bool) bool {
	return c.PutKey(c.key(query), resp, blocked, whitelisted)
}

// PutKey is Put for a query whose key (see Key) the caller already has.
func (c *Cache) PutKey(key string, resp *dns.Msg, blocked bool, whitelisted bool) bool {
	if key == "" || resp == nil {
		return false
	}

	ttl := c.computeTTL(resp, blocked)
	if ttl <= 0 {
		// A zero lifetime (min_ttl 0 with a 0-TTL or record-less answer, or
		// blocked_ttl 0) means do not cache. Storing an already-expired entry
		// would only take a slot, possibly evicting a live one.
		c.remove(key)
		return false
	}

	// Pack the response into wire-format bytes for independent storage. This
	// is done before taking the lock so readers are not blocked on it.
	data := dnsmsg.PackCopy(resp)
	if data == nil {
		return false // silently skip uncacheable messages
	}
	if c.maxEntryBytes > 0 && len(data) > c.maxEntryBytes {
		// Too large to keep (cache.max_entry_bytes); the client still
		// gets it, it is just looked up again next time.
		c.remove(key)
		return false
	}

	// An answer with a TTL of 0 is never served stale (RFC 8767 section 7).
	lowest, hasLowest := dnsmsg.LowestTTL(resp)
	now := time.Now()
	c.insert(key, &Entry{
		Data:        data,
		Blocked:     blocked,
		Whitelisted: whitelisted,
		DNSSEC:      dnsmsg.HasDNSSECData(resp),
		ExpiresAt:   now.Add(ttl),
		InsertedAt:  now,
		noStale:     hasLowest && lowest == 0,
	})
	return true
}

// remove removes the entry of key, if any: a newer answer that is not cached
// has taken its place, so it must not be served any more, stale included.
func (c *Cache) remove(key string) {
	c.mu.Lock()
	if old, ok := c.entries[key]; ok {
		c.removeLocked(key, old)
	}
	c.mu.Unlock()
}

// insert stores entry under key, replacing any entry there, and evicts one
// if the cache is over capacity.
func (c *Cache) insert(key string, entry *Entry) {
	entry.lfu.hash = c.lfu.hashKey(key)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.lfu.drainHits()

	if entry.blockTypes != 0 {
		c.nameBlocks.Add(1)
	}
	if old, ok := c.entries[key]; ok {
		if old.blockTypes != 0 {
			c.nameBlocks.Add(-1)
			if entry.blockTypes != 0 && !old.IsExpired() {
				// Another type blocked the name too: both stay answered by
				// their own entries, and either one's answer lifts it.
				entry.blockTypes |= old.blockTypes
			}
		}
		// Replacing a key reuses its heap slot and its place in the eviction
		// lists; nothing needs evicting.
		entry.slot = old.slot
		entry.slot.expiresAt = entry.ExpiresAt
		heap.Fix(&c.expiry, entry.slot.index)
		c.lfu.replace(old, entry)
		c.entries[key] = entry
		c.bytes += int64(len(entry.Data)) - int64(len(old.Data))
	} else {
		entry.slot = &expirySlot{key: key, expiresAt: entry.ExpiresAt}
		heap.Push(&c.expiry, entry.slot)
		c.entries[key] = entry
		c.bytes += int64(len(entry.Data))
		candidate := c.lfu.add(entry)
		if len(c.entries) > c.maxEntries {
			c.evict(candidate)
		}
	}
	c.evictForBytes()
	c.inserted.Add(1)
}

// evictForBytes evicts entries until the stored answers fit maxBytes. It
// keeps at least one entry, and stops if an eviction frees nothing. Must be
// called with c.mu held.
func (c *Cache) evictForBytes() {
	for c.maxBytes > 0 && c.bytes > c.maxBytes && len(c.entries) > 1 {
		n := len(c.entries)
		c.evict(nil)
		if len(c.entries) == n {
			return
		}
	}
}

// NameKey returns the key of the block of query's name, which answers
// every record type of it (see PutBlockedName): "lowername/*/qclass",
// "/CD" for a query with checking disabled, then any keyExtra segment. ""
// for a query with no question. The CD bit is part of it as it is of
// every cache key (see cacheKey): a block made by CD=1 lookups answers
// only CD=1 lookups, and only their allowed answers lift it.
func (c *Cache) NameKey(query *dns.Msg) string {
	if len(query.Question) == 0 {
		return ""
	}
	h := query.Question[0].Header()
	k := dnsmsg.LowerName(h.Name) + "/*/" + dnsutil.ClassToString(h.Class)
	if query.CheckingDisabled {
		k += "/CD"
	}
	return c.withExtra(query, k)
}

// typeBit is the bit of qtype in Entry.blockTypes: A, AAAA and HTTPS, the
// types filtering providers block a name on; 0 for every other type. A
// lookup of another type (AXFR, ANY, ...) can be refused for reasons that
// have nothing to do with filtering, so its block stays its own.
func typeBit(qtype uint16) uint8 {
	switch qtype {
	case dns.TypeA:
		return 1
	case dns.TypeAAAA:
		return 2
	case dns.TypeHTTPS:
		return 4
	}
	return 0
}

// BlocksName reports whether a blocked lookup of query blocks its whole
// name (see PutBlockedName): a lookup of A, AAAA or HTTPS.
func BlocksName(query *dns.Msg) bool {
	return len(query.Question) > 0 && typeBit(dns.RRToType(query.Question[0])) != 0
}

// PutBlockedName stores the block of query's name: the upstreams blocked
// its lookup, and every other record type of the name is answered as
// blocked too, for blocked_ttl, without asking them. source names what
// blocked it (Entry.BlockedBy). It reports whether the block was stored:
// only a lookup that BlocksName does, and blocked_ttl 0 stores nothing.
func (c *Cache) PutBlockedName(query *dns.Msg, source string) bool {
	if !BlocksName(query) || c.blockedTTL <= 0 {
		return false
	}
	now := time.Now()
	c.insert(c.NameKey(query), &Entry{
		Blocked:    true,
		BlockedBy:  source,
		ExpiresAt:  now.Add(c.blockedTTL),
		InsertedAt: now,
		blockTypes: typeBit(dns.RRToType(query.Question[0])),
	})
	return true
}

// BlockedName returns the block of query's name (see PutBlockedName), or
// nil when there is none, it has expired, or a lookup of query's own
// record type made it: that type's own entry answers it, so a lookup for
// it still refreshes the block (cache.renew_percent). An expired block is
// never served stale: an upstream that stopped blocking the name must not
// be overruled for longer than blocked_ttl.
func (c *Cache) BlockedName(query *dns.Msg) *Entry {
	if c.nameBlocks.Load() == 0 {
		return nil
	}
	key := c.NameKey(query)
	if key == "" {
		return nil
	}
	c.mu.RLock()
	entry := c.entries[key]
	c.mu.RUnlock()
	if entry == nil || entry.blockTypes&typeBit(dns.RRToType(query.Question[0])) != 0 {
		return nil
	}
	if entry.IsExpired() {
		c.removeExpired(key, entry)
		return nil
	}
	c.recordHit(entry)
	return entry
}

// UnblockName removes the block of query's name when a lookup of query's
// record type made it: that lookup, asked again, is no longer blocked, so
// the name's other types must be asked again too.
func (c *Cache) UnblockName(query *dns.Msg) {
	if c.nameBlocks.Load() == 0 || !BlocksName(query) {
		return
	}
	key := c.NameKey(query)
	bit := typeBit(dns.RRToType(query.Question[0]))
	c.mu.RLock()
	e := c.entries[key]
	c.mu.RUnlock()
	if e == nil || e.blockTypes&bit == 0 {
		return
	}
	c.mu.Lock()
	if e := c.entries[key]; e != nil && e.blockTypes&bit != 0 {
		c.removeLocked(key, e)
		c.invalidated.Add(1)
	}
	c.mu.Unlock()
}

// computeTTL determines the cache TTL for a response.
// For blocked responses, uses blockedTTL. For normal responses, respects the
// upstream DNS TTL, capped at MaxCacheTTL (RFC 8767 section 4) and floored at
// minTTL.
func (c *Cache) computeTTL(msg *dns.Msg, blocked bool) time.Duration {
	if blocked {
		return c.blockedTTL
	}

	// Respect the upstream TTL, floored at minTTL. ExtractMinTTL returns 0 when
	// no answer/authority record carries a TTL, which falls through the same
	// floor below (with minTTL 0 the result is 0, and Put does not cache).
	minRRTTL := min(time.Duration(dnsmsg.ExtractMinTTL(msg))*time.Second, MaxCacheTTL)
	if minRRTTL < c.minTTL {
		return c.minTTL
	}
	return minRRTTL
}

// evict removes one entry after a new one took the cache over capacity: an
// expired one if there is any, else the one the eviction policy picks (see
// tinylfu.go). candidate is the entry add returned, or nil. Must be called
// with c.mu held.
func (c *Cache) evict(candidate *Entry) {
	if len(c.expiry) > 0 && time.Now().After(c.expiry[0].expiresAt) {
		s := c.expiry[0]
		c.removeLocked(s.key, c.entries[s.key])
		c.expired.Add(1)
		return
	}
	if e := c.lfu.victim(candidate); e != nil {
		c.removeLocked(e.slot.key, e)
		c.evicted.Add(1)
	}
}

// removeLocked deletes key, its heap slot and its place in the eviction
// lists. Must be called with c.mu held.
func (c *Cache) removeLocked(key string, e *Entry) {
	if e.blockTypes != 0 {
		c.nameBlocks.Add(-1)
	}
	heap.Remove(&c.expiry, e.slot.index)
	c.lfu.remove(e)
	delete(c.entries, key)
	c.bytes -= int64(len(e.Data))
}

// Len returns the current number of entries in the cache.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Stats returns the cache's counters for the statistics report. Enabled is
// left for the caller, which knows the configuration.
func (c *Cache) Stats() stats.CacheInfo {
	return stats.CacheInfo{
		Entries:          c.Len(),
		MaxEntries:       c.maxEntries,
		Inserted:         c.inserted.Load(),
		Evicted:          c.evicted.Load(),
		Expired:          c.expired.Load(),
		Invalidated:      c.invalidated.Load(),
		RefreshesStarted: c.refreshesStarted.Load(),
	}
}

// Flush removes all entries from the cache and clears any pending refresh state.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.entries = make(map[string]*Entry)
	c.expiry = nil
	c.lfu.reset()
	c.nameBlocks.Store(0)
	c.bytes = 0
	c.mu.Unlock()
	// Clear in-flight refresh tracking so new refreshes can be triggered.
	c.refreshing.Clear()
}

// InvalidateIf removes every entry for which pred returns true and returns
// the count of removed entries. name is the domain FQDN extracted from the
// cache key (e.g. "example.com."). DomainSet.Contains normalises the trailing
// dot, so callers can pass the raw name to allowlist/blocklist checks directly.
// This method acquires the write lock for the full scan; call it from a
// background goroutine when operating on large caches.
func (c *Cache) InvalidateIf(pred func(name string, entry *Entry) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for key, entry := range c.entries {
		if pred(keyDomain(key), entry) {
			c.removeLocked(key, entry)
			count++
		}
	}
	c.invalidated.Add(uint64(count))
	return count
}

// keyDomain extracts the domain FQDN from a cache key.
// Cache keys have the form "lowername/qtype/qclass[/CD][/extra]", or for a
// name's block "lowername/*/qclass[/extra]".
func keyDomain(key string) string {
	// Labels may hold a '/' too (RFC 2317), so look for the final dot.
	idx := strings.LastIndex(key, "./")
	if idx < 0 {
		return key
	}
	return key[:idx+1]
}

// TimeLeft returns the whole seconds entry has left, at least 1. Record TTLs are
// lowered to it (see MakeCachedResponse) before the client minimums apply.
func TimeLeft(entry *Entry) uint32 {
	remaining := time.Until(entry.ExpiresAt)
	if remaining < time.Second {
		return 1
	}
	return uint32(remaining / time.Second)
}

// MakeCachedResponse creates a DNS response from a cached entry,
// adjusting the reply header to match the original query and updating
// TTLs to reflect time remaining. Each call returns an independent copy,
// unpacked (Data is nil). It returns nil if the stored bytes do not unpack.
func MakeCachedResponse(query *dns.Msg, entry *Entry) *dns.Msg {
	resp := entryReply(query, entry)
	if resp == nil {
		return nil
	}

	// Adjust TTLs based on remaining cache time
	remainingSec := TimeLeft(entry)

	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if rr.Header().TTL > remainingSec {
				rr.Header().TTL = remainingSec
			}
		}
	}
	return resp
}

// entryReply unpacks entry into a fresh, independent reply to query: the
// query's ID and question, Data nil (the listeners pack once after their own
// EDNS changes). nil if the stored bytes do not unpack.
func entryReply(query *dns.Msg, entry *Entry) *dns.Msg {
	resp := dnsmsg.UnpackCopy(entry.Data)
	if resp == nil {
		return nil
	}
	resp.ID = query.ID
	resp.Question = query.Question
	return resp
}

// staleUDPSize is the EDNS buffer size set on a stale reply that has none,
// so its OPT record, which carries the EDE option, is packed. The listeners
// replace it with the proxy's own (RFC 9715) or drop the OPT record for a
// client that sent none (RFC 6891).
const staleUDPSize = 1232

// MakeStaleResponse creates a reply to query from an expired entry (RFC
// 8767). Every record gets ttl as its TTL: section 4 says a resolver "MUST
// set the TTL of each expired record in the message to a value greater than
// 0", with a RECOMMENDED value of 30 seconds, so ttl 0 is raised to 1. The
// reply carries an Extended DNS Error (RFC 8914): code 19, Stale NXDOMAIN
// Answer, for an NXDOMAIN, otherwise code 3, Stale Answer. AD is cleared:
// the data was validated upstream when it was fetched, and its signatures may
// since have expired (RFC 8767 section 10). Each call returns an independent
// copy, unpacked; it returns nil if the stored bytes do not unpack.
func MakeStaleResponse(query *dns.Msg, entry *Entry, ttl uint32) *dns.Msg {
	resp := entryReply(query, entry)
	if resp == nil {
		return nil
	}
	resp.AuthenticatedData = false
	if ttl == 0 {
		ttl = 1
	}
	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if _, ok := rr.(*dns.OPT); ok {
				continue
			}
			rr.Header().TTL = ttl
		}
	}

	code := dns.ExtendedErrorStaleAnswer
	if resp.Rcode == dns.RcodeNameError {
		code = dns.ExtendedErrorStaleNXDOMAINAnswer
	}
	resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: code})
	if resp.UDPSize == 0 {
		resp.UDPSize = staleUDPSize
	}
	return resp
}
