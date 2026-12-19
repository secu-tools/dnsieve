// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package cache

import (
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func TestNameKey(t *testing.T) {
	c := New(10, 3600, 60, 0)
	a := makeQuery("Ads.Example.com", dns.TypeA)
	aaaa := makeQuery("ads.example.com", dns.TypeAAAA)
	if k := c.NameKey(a); k != "ads.example.com./*/IN" || k != c.NameKey(aaaa) {
		t.Errorf("keys %q and %q, want both ads.example.com./*/IN", k, c.NameKey(aaaa))
	}
	aaaa.CheckingDisabled = true
	if k := c.NameKey(aaaa); k != "ads.example.com./*/IN/CD" {
		t.Errorf("CD key %q, want ads.example.com./*/IN/CD", k)
	}
	if c.NameKey(new(dns.Msg)) != "" {
		t.Error("a query with no question has no key")
	}
	c.SetKeyExtra(func(*dns.Msg) string { return "198.51.100.0/24" })
	if k := c.NameKey(a); k != "ads.example.com./*/IN/198.51.100.0/24" {
		t.Errorf("key %q, want the extra segment", k)
	}
	if k := c.NameKey(aaaa); k != "ads.example.com./*/IN/CD/198.51.100.0/24" {
		t.Errorf("CD key %q, want the CD segment before the extra one", k)
	}
	if keyDomain(c.NameKey(a)) != "ads.example.com." || keyDomain(c.NameKey(aaaa)) != "ads.example.com." {
		t.Error("keyDomain must find the name, for InvalidateIf")
	}
}

// A block made by CD=1 lookups answers and is lifted by CD=1 lookups only,
// and a CD=0 block by CD=0 lookups only (RFC 4035 s4.7, as for every entry).
func TestBlockedName_CDKeptApart(t *testing.T) {
	c := New(10, 3600, 60, 0)
	cd := func(q *dns.Msg) *dns.Msg { q.CheckingDisabled = true; return q }
	c.PutBlockedName(makeQuery("ads.example.com", dns.TypeA), "Plain")
	if c.BlockedName(cd(makeQuery("ads.example.com", dns.TypeAAAA))) != nil {
		t.Error("a CD=0 block must not answer a CD=1 lookup")
	}
	c.PutBlockedName(cd(makeQuery("ads.example.com", dns.TypeA)), "Checking")
	if e := c.BlockedName(cd(makeQuery("ads.example.com", dns.TypeAAAA))); e == nil || e.BlockedBy != "Checking" {
		t.Errorf("CD=1 AAAA got %+v, want the CD=1 block", e)
	}
	if e := c.BlockedName(makeQuery("ads.example.com", dns.TypeAAAA)); e == nil || e.BlockedBy != "Plain" {
		t.Errorf("CD=0 AAAA got %+v, want the CD=0 block", e)
	}
	// An allowed CD=1 A lifts only the CD=1 block.
	c.UnblockName(cd(makeQuery("ads.example.com", dns.TypeA)))
	if c.BlockedName(cd(makeQuery("ads.example.com", dns.TypeAAAA))) != nil {
		t.Error("the CD=1 block was not lifted")
	}
	if c.BlockedName(makeQuery("ads.example.com", dns.TypeAAAA)) == nil {
		t.Error("lifting the CD=1 block must keep the CD=0 one")
	}
	if n := c.nameBlocks.Load(); n != 1 {
		t.Errorf("name blocks %d, want 1", n)
	}
}

func TestBlockedName(t *testing.T) {
	c := New(10, 3600, 60, 0)
	a := makeQuery("ads.example.com", dns.TypeA)
	if !c.PutBlockedName(a, "Filter") {
		t.Fatal("not stored")
	}
	if c.BlockedName(a) != nil {
		t.Error("the type that made the block is answered by its own entry")
	}
	e := c.BlockedName(makeQuery("ADS.example.com", dns.TypeHTTPS))
	if e == nil || !e.Blocked || e.BlockedBy != "Filter" || e.Data != nil {
		t.Fatalf("entry %+v", e)
	}
	if got := e.ExpiresAt.Sub(e.InsertedAt); got != time.Hour {
		t.Errorf("lifetime %v, want blocked_ttl", got)
	}
	if c.BlockedName(makeQuery("other.example.com", dns.TypeAAAA)) != nil {
		t.Error("another name is not blocked")
	}
	chaos := makeQuery("ads.example.com", dns.TypeTXT)
	chaos.Question[0].Header().Class = dns.ClassCHAOS
	if c.BlockedName(chaos) != nil {
		t.Error("another class is not blocked")
	}
	// The per-type lookups never see it.
	if e, _ := c.Get(makeQuery("ads.example.com", dns.TypeAAAA)); e != nil {
		t.Error("Get must not return the block of the name")
	}
	if c.Stale(makeQuery("ads.example.com", dns.TypeAAAA)) != nil {
		t.Error("Stale must not return the block of the name")
	}
}

func TestBlockedName_BlockedTTLZero(t *testing.T) {
	c := New(10, 0, 60, 0)
	q := makeQuery("ads.example.com", dns.TypeA)
	if c.PutBlockedName(q, "x") || c.Len() != 0 {
		t.Error("blocked_ttl 0 stores nothing")
	}
	if New(10, 3600, 60, 0).PutBlockedName(new(dns.Msg), "x") {
		t.Error("a query with no question stores nothing")
	}
}

// An expired block of a name is removed, never served stale.
func TestBlockedName_Expired(t *testing.T) {
	c := New(10, 3600, 60, 0)
	c.SetServeStale(time.Hour)
	q := makeQuery("ads.example.com", dns.TypeA)
	key := c.NameKey(q)
	c.PutBlockedName(q, "x")
	c.mu.Lock()
	c.entries[key].ExpiresAt = time.Now().Add(-time.Second)
	c.mu.Unlock()
	if c.BlockedName(makeQuery("ads.example.com", dns.TypeAAAA)) != nil {
		t.Error("an expired block must not be returned")
	}
	if c.Len() != 0 || c.Stats().Expired != 1 || c.nameBlocks.Load() != 0 {
		t.Errorf("len=%d expired=%d blocks=%d, want 0, 1 and 0", c.Len(), c.Stats().Expired, c.nameBlocks.Load())
	}
}

func TestUnblockName(t *testing.T) {
	c := New(10, 3600, 60, 0)
	q := makeQuery("ads.example.com", dns.TypeA)
	c.PutBlockedName(q, "x")
	c.UnblockName(makeQuery("ads.example.com", dns.TypeAAAA))
	if c.Len() != 1 {
		t.Fatal("an answer for another type must not lift the block")
	}
	c.UnblockName(q)
	if c.Len() != 0 || c.Stats().Invalidated != 1 || c.nameBlocks.Load() != 0 {
		t.Errorf("len=%d invalidated=%d blocks=%d, want 0, 1 and 0", c.Len(), c.Stats().Invalidated, c.nameBlocks.Load())
	}
	c.UnblockName(q) // nothing left: no-op
	c.UnblockName(new(dns.Msg))
}

// A block of a name takes one slot, counted and evicted like any entry.
func TestBlockedName_CountsTowardMaxEntries(t *testing.T) {
	c := New(2, 3600, 60, 0)
	for _, name := range []string{"a.example", "b.example", "c.example"} {
		c.PutBlockedName(makeQuery(name, dns.TypeA), "x")
	}
	if c.Len() != 2 || c.Stats().Evicted != 1 || c.nameBlocks.Load() != 2 {
		t.Errorf("len=%d evicted=%d blocks=%d, want 2, 1 and 2", c.Len(), c.Stats().Evicted, c.nameBlocks.Load())
	}
}

// Storing again keeps one block, with the latest source (the types add up:
// see TestBlockedName_TwoTypes).
func TestBlockedName_Replaced(t *testing.T) {
	c := New(10, 3600, 60, 0)
	q := makeQuery("ads.example.com", dns.TypeA)
	c.PutBlockedName(q, "one")
	c.PutBlockedName(makeQuery("ads.example.com", dns.TypeAAAA), "two")
	if c.Len() != 1 || c.nameBlocks.Load() != 1 {
		t.Fatalf("len=%d blocks=%d, want 1 and 1", c.Len(), c.nameBlocks.Load())
	}
	if e := c.BlockedName(makeQuery("ads.example.com", dns.TypeHTTPS)); e == nil || e.BlockedBy != "two" {
		t.Errorf("entry %+v, want the latest block, by two", e)
	}
}

// With no block stored, lookups return at once; Flush forgets the count.
func TestBlockedName_Count(t *testing.T) {
	c := New(10, 3600, 60, 0)
	q := makeQuery("ads.example.com", dns.TypeAAAA)
	if c.BlockedName(q) != nil {
		t.Fatal("no block stored")
	}
	c.PutBlockedName(makeQuery("ads.example.com", dns.TypeA), "x")
	c.Put(q, makeResp(q, 300), false, false) // a per-type entry is not counted
	if c.nameBlocks.Load() != 1 || c.BlockedName(q) == nil {
		t.Fatalf("blocks=%d, want 1 and the block found", c.nameBlocks.Load())
	}
	n := c.InvalidateIf(func(string, *Entry) bool { return true })
	if n != 2 || c.nameBlocks.Load() != 0 {
		t.Errorf("invalidated %d, blocks %d; want 2 and 0", n, c.nameBlocks.Load())
	}
	c.PutBlockedName(makeQuery("ads.example.com", dns.TypeA), "x")
	c.Flush()
	if c.nameBlocks.Load() != 0 {
		t.Error("Flush must reset the count")
	}
}

// Only a block of A, AAAA or HTTPS blocks the name: a refused AXFR or ANY
// says nothing about the filtering of the name.
func TestBlockedName_OnlyFilteredTypes(t *testing.T) {
	c := New(10, 3600, 60, 0)
	for _, qt := range []uint16{dns.TypeAXFR, dns.TypeANY, dns.TypeTXT, dns.TypeMX} {
		if c.PutBlockedName(makeQuery("example.com", qt), "x") {
			t.Errorf("%s stored a block of the name", dns.TypeToString[qt])
		}
	}
	if c.Len() != 0 {
		t.Fatalf("len=%d, want 0", c.Len())
	}
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		if !BlocksName(makeQuery("example.com", qt)) {
			t.Errorf("%s must block the name", dns.TypeToString[qt])
		}
	}
	if BlocksName(new(dns.Msg)) {
		t.Error("a query with no question blocks nothing")
	}
}

// Two types that blocked the name are each answered by their own entries,
// and an answer for either one lifts the block.
func TestBlockedName_TwoTypes(t *testing.T) {
	for _, lift := range []uint16{dns.TypeA, dns.TypeAAAA} {
		c := New(10, 3600, 60, 0)
		a := makeQuery("ads.example.com", dns.TypeA)
		aaaa := makeQuery("ads.example.com", dns.TypeAAAA)
		c.PutBlockedName(a, "x")
		c.PutBlockedName(aaaa, "x")
		if c.BlockedName(a) != nil || c.BlockedName(aaaa) != nil {
			t.Fatal("A and AAAA are answered by their own entries")
		}
		if c.BlockedName(makeQuery("ads.example.com", dns.TypeHTTPS)) == nil {
			t.Fatal("HTTPS must be blocked")
		}
		c.UnblockName(makeQuery("ads.example.com", lift))
		if c.Len() != 0 {
			t.Errorf("an allowed %s answer must lift the block", dns.TypeToString[lift])
		}
	}
}

// An expired block is not merged into a new one: only the new type made it.
func TestBlockedName_ExpiredNotMerged(t *testing.T) {
	c := New(10, 3600, 60, 0)
	c.PutBlockedName(makeQuery("ads.example.com", dns.TypeA), "x")
	c.mu.Lock()
	c.entries[c.NameKey(makeQuery("ads.example.com", dns.TypeA))].ExpiresAt = time.Now().Add(-time.Second)
	c.mu.Unlock()
	c.PutBlockedName(makeQuery("ads.example.com", dns.TypeAAAA), "x")
	if c.BlockedName(makeQuery("ads.example.com", dns.TypeA)) == nil {
		t.Error("A must now be answered by the block of the name")
	}
}
