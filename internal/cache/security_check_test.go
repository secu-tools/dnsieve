// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Security regression tests for the cache's memory bound (SEC-05).
package cache

import (
	"fmt"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// txtAnswer returns a query for name and an answer of about size bytes.
func txtAnswer(name string, size int) (*dns.Msg, *dns.Msg) {
	q := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeTXT)
	resp := dnsmsg.NewReply(q)
	var txt []string
	for size > 0 {
		n := min(size, 255)
		txt = append(txt, strings.Repeat("x", n))
		size -= n + 1
	}
	resp.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 3600},
		TXT: rdata.TXT{Txt: txt},
	}}
	return q, resp
}

// cacheBytes returns the cache's running byte total.
func cacheBytes(c *Cache) int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.bytes
}

// storedBytes sums the stored answers directly, to check c.bytes.
func storedBytes(c *Cache) int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var n int64
	for _, e := range c.entries {
		n += int64(len(e.Data))
	}
	return n
}

// With the default limits, 200 answers of about 59 KB (which anyone who
// controls a zone can produce) are not stored, and ordinary ones are.
func TestSecurity_DefaultLimitsRefuseHugeAnswers(t *testing.T) {
	def := config.DefaultConfig().Cache
	c := New(def.MaxEntries, 3600, 60, 0)
	c.SetSizeLimits(def.MaxEntryBytes, def.EffectiveMaxBytes())

	for i := range 200 {
		q, resp := txtAnswer(fmt.Sprintf("n%d.big-zone.net.", i), 59000)
		if c.Put(q, resp, false, false) {
			t.Fatalf("a %d-byte answer was cached over max_entry_bytes = %d", 59000, def.MaxEntryBytes)
		}
	}
	q, resp := txtAnswer("ok.example.net.", 300)
	if !c.Put(q, resp, false, false) {
		t.Fatal("an ordinary answer was not cached")
	}
	if got := cacheBytes(c); got > 4096 || got != storedBytes(c) || c.Len() != 1 {
		t.Errorf("bytes = %d (stored %d, %d entries); want only the ordinary answer", got, storedBytes(c), c.Len())
	}
}

// The byte budget holds however many entries fit by count, evicts to stay
// under it, and its accounting follows replacement, invalidation and Flush.
func TestSecurity_ByteBudgetIsEnforced(t *testing.T) {
	c := New(10000, 3600, 60, 0)
	c.SetSizeLimits(16384, 100_000)

	for i := range 100 {
		q, resp := txtAnswer(fmt.Sprintf("n%d.zone.net.", i), 8000)
		c.Put(q, resp, false, false)
		if b := cacheBytes(c); b > 100_000 {
			t.Fatalf("after %d answers bytes = %d, over the 100000 budget", i+1, b)
		}
	}
	if n := c.Len(); n == 0 || n > 13 {
		t.Errorf("%d entries of about 8 KB kept under a 100 KB budget", n)
	}
	if cacheBytes(c) != storedBytes(c) {
		t.Fatalf("bytes = %d, stored %d", cacheBytes(c), storedBytes(c))
	}

	// Replacing an entry with a smaller answer lowers the total.
	q, small := txtAnswer("n99.zone.net.", 100)
	before := cacheBytes(c)
	c.Put(q, small, false, false)
	if cacheBytes(c) >= before || cacheBytes(c) != storedBytes(c) {
		t.Errorf("after replacement bytes = %d (was %d, stored %d)", cacheBytes(c), before, storedBytes(c))
	}

	c.InvalidateIf(func(name string, _ *Entry) bool { return name == "n99.zone.net." })
	if cacheBytes(c) != storedBytes(c) {
		t.Errorf("after invalidation bytes = %d, stored %d", cacheBytes(c), storedBytes(c))
	}
	c.Flush()
	if cacheBytes(c) != 0 {
		t.Errorf("after Flush bytes = %d, want 0", cacheBytes(c))
	}
}

// cache.max_bytes = 0 means max_entries x AutoBytesPerEntry.
func TestSecurity_AutoByteBudget(t *testing.T) {
	cc := config.DefaultConfig().Cache
	if got, want := cc.EffectiveMaxBytes(), int64(cc.MaxEntries)*config.AutoBytesPerEntry; got != want {
		t.Errorf("EffectiveMaxBytes() = %d, want %d", got, want)
	}
	cc.MaxBytes = 12345
	if got := cc.EffectiveMaxBytes(); got != 12345 {
		t.Errorf("explicit max_bytes: EffectiveMaxBytes() = %d", got)
	}
}

// An answer refused for being over max_entry_bytes also drops what the key
// held before, so an outdated answer (or a block the upstreams have since
// lifted) is not served on.
func TestSecurity_OversizeAnswerDropsOldEntry(t *testing.T) {
	c := New(100, 3600, 60, 0)
	c.SetSizeLimits(4096, 0)

	q, small := txtAnswer("changed.example.net.", 300)
	if !c.Put(q, small, true, false) {
		t.Fatal("blocked answer was not cached")
	}
	_, big := txtAnswer("changed.example.net.", 20000)
	if c.Put(q, big, false, false) {
		t.Fatal("oversize answer was cached")
	}
	if e, _ := c.Get(q); e != nil {
		t.Errorf("old entry still served (blocked=%v) after an oversize refresh", e.Blocked)
	}
	if got := cacheBytes(c); got != 0 || c.Len() != 0 {
		t.Errorf("bytes = %d, entries = %d; want an empty cache", got, c.Len())
	}
	// A key that held nothing is unaffected.
	if c.Put(q, big, false, false) || c.Len() != 0 {
		t.Error("oversize answer for an empty key changed the cache")
	}
}
