// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package cache

import (
	"container/heap"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

// TestStatsCounters checks each counter of Stats: inserts, live evictions,
// expired removals (on lookup and by eviction) and invalidations.
func TestStatsCounters(t *testing.T) {
	c := New(2, 3600, 1, 0)
	qa := makeQuery("a.example.com.", dns.TypeA)
	qb := makeQuery("b.example.com.", dns.TypeA)
	qc := makeQuery("c.example.com.", dns.TypeA)

	c.Put(qa, makeResp(qa, 300), false, false)
	c.Put(qb, makeResp(qb, 600), false, false)
	c.Put(qa, makeResp(qa, 300), false, false) // replacement: an insert, no eviction
	c.Put(qc, makeResp(qc, 900), false, false) // full: evicts b, still live (tie with a)

	s := c.Stats()
	if s.Inserted != 4 || s.Evicted != 1 || s.Expired != 0 || s.Entries != 2 || s.MaxEntries != 2 {
		t.Fatalf("after puts: %+v", s)
	}

	// Expire a and look it up: removed as expired, not evicted.
	c.mu.Lock()
	c.entries[c.key(qa)].ExpiresAt = time.Now().Add(-time.Second)
	c.mu.Unlock()
	if e, _ := c.Get(qa); e != nil {
		t.Fatal("expired entry served")
	}
	if s = c.Stats(); s.Expired != 1 || s.Evicted != 1 {
		t.Fatalf("after expired lookup: %+v", s)
	}

	// An expired entry chosen for eviction counts as expired too.
	c.Put(qb, makeResp(qb, 600), false, false)
	c.mu.Lock()
	ec := c.entries[c.key(qc)]
	ec.ExpiresAt = time.Now().Add(-time.Second)
	ec.slot.expiresAt = ec.ExpiresAt
	heap.Fix(&c.expiry, ec.slot.index)
	c.mu.Unlock()
	c.Put(qa, makeResp(qa, 300), false, false)
	if s = c.Stats(); s.Expired != 2 || s.Evicted != 1 {
		t.Fatalf("after evicting an expired entry: %+v", s)
	}

	if n := c.InvalidateIf(func(string, *Entry) bool { return true }); n != 2 {
		t.Fatalf("invalidated %d", n)
	}
	if s = c.Stats(); s.Invalidated != 2 || s.Entries != 0 {
		t.Fatalf("after invalidate: %+v", s)
	}
}

func TestKeyMatchesCacheKey(t *testing.T) {
	c := New(10, 0, 0, 0)
	q := makeQuery("Mixed.Example.COM.", dns.TypeAAAA)
	q.CheckingDisabled = true
	if got, want := c.Key(q), "mixed.example.com./AAAA/IN/CD"; got != want {
		t.Fatalf("Key = %q, want %q", got, want)
	}
}
