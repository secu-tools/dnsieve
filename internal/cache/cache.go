// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
// Package cache provides a concurrent-safe DNS response cache with TTL
// expiration and TTL-priority eviction for DNSieve.
// When capacity is reached, the entry with the earliest expiration time is
// evicted first (not least-recently-used). This avoids premature eviction of
// long-lived records while still bounding memory use.
package cache

import (
	"container/heap"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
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

	// slot is this entry's position in the expiry heap. It is only read or
	// written with Cache.mu held.
	slot *expirySlot
}

// IsExpired reports whether this entry has passed its TTL.
func (e *Entry) IsExpired() bool {
	return time.Now().After(e.ExpiresAt)
}

// expirySlot is one cache key's entry in the expiry heap.
type expirySlot struct {
	key       string
	expiresAt time.Time
	index     int
}

// expiryHeap is a min-heap of cache keys ordered by expiration time, so the
// entry to evict is found in O(log n) instead of scanning the whole map under
// the write lock on every insert at capacity.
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
	maxEntries   int
	blockedTTL   time.Duration
	minTTL       time.Duration
	renewPercent int      // % of TTL remaining that triggers background refresh (0 = disabled)
	refreshing   sync.Map // tracks keys with an in-flight background refresh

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
		minTTLSec = 1800
	}
	return &Cache{
		entries:      make(map[string]*Entry),
		maxEntries:   maxEntries,
		blockedTTL:   time.Duration(blockedTTLSec) * time.Second,
		minTTL:       time.Duration(minTTLSec) * time.Second,
		renewPercent: renewPercent,
	}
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
	k := cacheKey(query)
	if k != "" && c.keyExtra != nil {
		if x := c.keyExtra(query); x != "" {
			k += "/" + x
		}
	}
	return k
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
// Returns (nil, false) if not found or expired. When an entry's remaining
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
		c.mu.Lock()
		// Another goroutine may have replaced the entry since the read lock
		// was released; only remove the one that was found expired.
		if c.entries[key] == entry {
			c.removeLocked(key, entry)
		}
		c.mu.Unlock()
		return nil, false
	}

	// Background refresh: trigger when remaining TTL falls below renewPercent.
	// Only one refresh goroutine is in flight per key at a time.
	// Both blocked and non-blocked entries are eligible so that upstream
	// block-status changes are reflected before the entry expires.
	var refreshTriggered bool
	if c.renewPercent > 0 && c.refreshFunc != nil {
		lastTTL := entry.ExpiresAt.Sub(entry.InsertedAt)
		remaining := time.Until(entry.ExpiresAt)
		threshold := lastTTL * time.Duration(c.renewPercent) / 100
		if remaining > 0 && remaining < threshold {
			refreshTriggered = c.triggerRefresh(key, query)
		}
	}

	return entry, refreshTriggered
}

// triggerRefresh launches a background refresh for key if none is already
// in flight. Returns true when a new goroutine was launched, false when a
// refresh was already in flight. It clones the query to avoid sharing the
// caller's pointer.
func (c *Cache) triggerRefresh(key string, query *dns.Msg) bool {
	if _, loaded := c.refreshing.LoadOrStore(key, struct{}{}); loaded {
		return false // refresh already in flight for this key
	}
	queryCopy := cloneMsg(query)
	if queryCopy == nil {
		c.refreshing.Delete(key)
		return false
	}
	go func() {
		defer c.refreshing.Delete(key)
		c.refreshFunc(queryCopy)
	}()
	return true
}

// Put stores a DNS response in the cache.
// blocked marks entries that represent a block signal from upstream or local rules.
// whitelisted marks entries that were resolved via the whitelist resolver.
// The TTL is computed from the response records, clamped by config limits.
//
// It reports whether the response was stored: a zero lifetime, an uncachable
// query or a message that does not pack is not.
func (c *Cache) Put(query *dns.Msg, resp *dns.Msg, blocked bool, whitelisted bool) bool {
	key := c.key(query)
	if key == "" || resp == nil {
		return false
	}

	ttl := c.computeTTL(resp, blocked)
	if ttl <= 0 {
		// A zero lifetime (min_ttl 0 with a 0-TTL or record-less answer, or
		// blocked_ttl 0) means do not cache. Storing an already-expired entry
		// would only take a slot, possibly evicting a live one.
		return false
	}

	// Pack the response into wire-format bytes for independent storage. This
	// is done before taking the lock so readers are not blocked on it.
	if err := resp.Pack(); err != nil {
		return false // silently skip uncacheable messages
	}
	data := make([]byte, len(resp.Data))
	copy(data, resp.Data)

	now := time.Now()
	entry := &Entry{
		Data:        data,
		Blocked:     blocked,
		Whitelisted: whitelisted,
		DNSSEC:      dnsmsg.HasDNSSECData(resp),
		ExpiresAt:   now.Add(ttl),
		InsertedAt:  now,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if old, ok := c.entries[key]; ok {
		// Replacing a key reuses its heap slot; nothing needs evicting.
		entry.slot = old.slot
		entry.slot.expiresAt = entry.ExpiresAt
		heap.Fix(&c.expiry, entry.slot.index)
	} else {
		if len(c.entries) >= c.maxEntries {
			c.evictOldest()
		}
		entry.slot = &expirySlot{key: key, expiresAt: entry.ExpiresAt}
		heap.Push(&c.expiry, entry.slot)
	}
	c.entries[key] = entry
	return true
}

// computeTTL determines the cache TTL for a response.
// For blocked responses, uses blockedTTL. For normal responses, respects the
// upstream DNS TTL but enforces a minimum floor (minTTL).
func (c *Cache) computeTTL(msg *dns.Msg, blocked bool) time.Duration {
	if blocked {
		return c.blockedTTL
	}

	// Respect the upstream TTL, floored at minTTL. ExtractMinTTL returns 0 when
	// no answer/authority record carries a TTL, which falls through the same
	// floor below (with minTTL 0 the result is 0, and Put does not cache).
	minRRTTL := time.Duration(dnsmsg.ExtractMinTTL(msg)) * time.Second
	if minRRTTL < c.minTTL {
		return c.minTTL
	}
	return minRRTTL
}

// evictOldest removes the entry with the earliest expiration time (TTL-priority
// eviction). An expired entry, if any, always has the earliest expiration, so
// it goes first. Must be called with c.mu held.
func (c *Cache) evictOldest() {
	if len(c.expiry) == 0 {
		return
	}
	s := heap.Pop(&c.expiry).(*expirySlot)
	delete(c.entries, s.key)
}

// removeLocked deletes key and its heap slot. Must be called with c.mu held.
func (c *Cache) removeLocked(key string, e *Entry) {
	heap.Remove(&c.expiry, e.slot.index)
	delete(c.entries, key)
}

// Len returns the current number of entries in the cache.
func (c *Cache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

// Flush removes all entries from the cache and clears any pending refresh state.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.entries = make(map[string]*Entry)
	c.expiry = nil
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
	return count
}

// keyDomain extracts the domain FQDN from a cache key.
// Cache keys have the form "lowername/qtype/qclass[/CD][/extra]".
func keyDomain(key string) string {
	idx := strings.IndexByte(key, '/')
	if idx < 0 {
		return key
	}
	return key[:idx]
}

// cloneMsg returns a deep copy of a DNS message by packing to wire format
// and unpacking into a fresh Msg. Returns nil if pack/unpack fails.
func cloneMsg(m *dns.Msg) *dns.Msg {
	if m == nil {
		return nil
	}
	if err := m.Pack(); err != nil {
		return nil
	}
	clone := new(dns.Msg)
	clone.Data = make([]byte, len(m.Data))
	copy(clone.Data, m.Data)
	if err := clone.Unpack(); err != nil {
		return nil
	}
	return clone
}

// TimeLeft returns the whole seconds entry has left, at least 1: the most a
// record served from it is given (see MakeCachedResponse).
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
	// Unpack from stored wire bytes -- gives a fresh, independent message.
	resp := new(dns.Msg)
	resp.Data = make([]byte, len(entry.Data))
	copy(resp.Data, entry.Data)
	if err := resp.Unpack(); err != nil {
		return nil
	}

	resp.ID = query.ID
	resp.Question = query.Question

	// Adjust TTLs based on remaining cache time
	remainingSec := TimeLeft(entry)

	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			if rr.Header().TTL > remainingSec {
				rr.Header().TTL = remainingSec
			}
		}
	}

	// Data still holds the stored bytes, which no longer match the fields
	// changed above; clear it so it cannot be sent by mistake. The listeners
	// pack once after their own EDNS changes.
	resp.Data = nil

	return resp
}
