// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package cache

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// Shared test helpers; see internal/testutil.
var (
	makeQuery = testutil.Query
)

func makeResp(query *dns.Msg, ttl uint32) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.Header{Name: query.Question[0].Header().Name, Class: dns.ClassINET, TTL: ttl},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})
	return resp
}

func TestNew_Defaults(t *testing.T) {
	c := New(0, 0, 0, 0)
	if c.maxEntries != 10000 {
		t.Errorf("expected default maxEntries 10000, got %d", c.maxEntries)
	}
}

func TestNew_CustomValues(t *testing.T) {
	c := New(500, 3600, 5, 0)
	if c.maxEntries != 500 {
		t.Errorf("expected maxEntries 500, got %d", c.maxEntries)
	}
}

func TestPutGet_BasicRoundTrip(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("example.com", dns.TypeA)
	resp := makeResp(query, 300)

	c.Put(query, resp, false, false)

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit")
	}
	if entry.Blocked {
		t.Error("entry should not be blocked")
	}
	cached := MakeCachedResponse(query, entry)
	if cached == nil || len(cached.Answer) != 1 {
		t.Error("cached msg should have 1 answer")
	}
}

func TestPutGet_BlockedEntry(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("malware.example.com", dns.TypeA)
	resp := makeResp(query, 300)

	c.Put(query, resp, true, false)

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit")
	}
	if !entry.Blocked {
		t.Error("entry should be blocked")
	}
}

func TestPutGet_CaseSensitivity(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query1 := makeQuery("example.com", dns.TypeA)
	resp := makeResp(query1, 300)
	c.Put(query1, resp, false, false)

	query2 := makeQuery("EXAMPLE.COM", dns.TypeA)
	entry, _ := c.Get(query2)
	if entry == nil {
		t.Fatal("cache should be case-insensitive for domain names")
	}
}

func TestPutGet_DifferentTypes(t *testing.T) {
	c := New(100, 3600, 5, 0)

	queryA := makeQuery("example.com", dns.TypeA)
	respA := makeResp(queryA, 300)
	c.Put(queryA, respA, false, false)

	queryAAAA := makeQuery("example.com", dns.TypeAAAA)
	if entry, _ := c.Get(queryAAAA); entry != nil {
		t.Error("A and AAAA should have different cache keys")
	}
}

func TestGet_Miss(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("nonexistent.example.com", dns.TypeA)
	if entry, _ := c.Get(query); entry != nil {
		t.Error("expected cache miss")
	}
}

func TestGet_Expired(t *testing.T) {
	c := New(100, 1, 1, 0)

	query := makeQuery("example.com", dns.TypeA)
	resp := makeResp(query, 1)
	c.Put(query, resp, false, false)

	time.Sleep(1200 * time.Millisecond)

	entry, _ := c.Get(query)
	if entry != nil {
		t.Error("expired entry should return nil")
	}
}

func TestPut_EmptyQuery(t *testing.T) {
	c := New(100, 3600, 5, 0)

	empty := &dns.Msg{}
	resp := &dns.Msg{}
	c.Put(empty, resp, false, false)

	if c.Len() != 0 {
		t.Error("empty query should not be cached")
	}
}

func TestPut_NilResponse(t *testing.T) {
	c := New(100, 3600, 5, 0)
	query := makeQuery("example.com", dns.TypeA)
	c.Put(query, nil, false, false)

	if c.Len() != 0 {
		t.Error("nil response should not be cached")
	}
}

func TestPut_Eviction(t *testing.T) {
	c := New(3, 86400, 10, 0)

	for i := 0; i < 5; i++ {
		query := makeQuery(fmt.Sprintf("test%d.example.com", i), dns.TypeA)
		resp := makeResp(query, 300)
		c.Put(query, resp, false, false)
	}

	if c.Len() > 3 {
		t.Errorf("cache should have at most 3 entries, got %d", c.Len())
	}
}

func TestFlush(t *testing.T) {
	c := New(100, 3600, 5, 0)

	for i := 0; i < 10; i++ {
		query := makeQuery(fmt.Sprintf("test%d.example.com", i), dns.TypeA)
		resp := makeResp(query, 300)
		c.Put(query, resp, false, false)
	}

	if c.Len() != 10 {
		t.Errorf("expected 10 entries, got %d", c.Len())
	}

	c.Flush()

	if c.Len() != 0 {
		t.Errorf("expected 0 entries after flush, got %d", c.Len())
	}
}

func TestPut_Overwrite(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("example.com", dns.TypeA)
	resp1 := makeResp(query, 100)
	c.Put(query, resp1, false, false)

	resp2 := makeResp(query, 500)
	c.Put(query, resp2, true, false)

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit")
	}
	if !entry.Blocked {
		t.Error("overwritten entry should be blocked")
	}
}

func TestPut_DeepCopy(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("example.com", dns.TypeA)
	resp := makeResp(query, 300)
	c.Put(query, resp, false, false)

	// Modify the original response (change IP via the embedded rdata field)
	resp.Answer[0].(*dns.A).A = rdata.A{Addr: netip.MustParseAddr("1.1.1.1")}

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit")
	}
	cached := MakeCachedResponse(query, entry)
	if cached == nil {
		t.Fatal("MakeCachedResponse returned nil")
	}
	a := cached.Answer[0].(*dns.A)
	if a.Addr == netip.MustParseAddr("1.1.1.1") {
		t.Error("cache should store a deep copy, not a reference")
	}
}

func TestMakeCachedResponse(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("example.com", dns.TypeA)
	resp := makeResp(query, 300)
	c.Put(query, resp, false, false)

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit")
	}

	newQuery := makeQuery("example.com", dns.TypeA)
	newQuery.ID = 12345

	cachedResp := MakeCachedResponse(newQuery, entry)
	if cachedResp == nil {
		t.Fatal("MakeCachedResponse returned nil")
	}
	if cachedResp.ID != 12345 {
		t.Errorf("cached response should use new query ID, got %d", cachedResp.ID)
	}
}

func TestMakeCachedResponse_TTLDecrement(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("ttl.example.com", dns.TypeA)
	resp := makeResp(query, 300)
	c.Put(query, resp, false, false)

	// Wait a moment to allow some time to elapse.
	time.Sleep(1100 * time.Millisecond)

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("entry should still be present after 1s")
	}

	cached := MakeCachedResponse(query, entry)
	if cached == nil {
		t.Fatal("MakeCachedResponse returned nil")
	}
	if len(cached.Answer) == 0 {
		t.Fatal("expected at least one answer")
	}
	ttl := cached.Answer[0].Header().TTL
	if ttl >= 300 {
		t.Errorf("expected TTL < 300 after 1s elapsed, got %d", ttl)
	}
}

func TestConcurrentAccess(t *testing.T) {
	c := New(100, 3600, 5, 0)
	done := make(chan struct{})

	for i := 0; i < 10; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				query := makeQuery(fmt.Sprintf("test%d-%d.example.com", n, j), dns.TypeA)
				resp := makeResp(query, 300)
				c.Put(query, resp, false, false)
			}
		}(i)
	}

	for i := 0; i < 10; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				query := makeQuery(fmt.Sprintf("test%d-%d.example.com", n, j), dns.TypeA)
				c.Get(query)
			}
		}(i)
	}

	for i := 0; i < 20; i++ {
		<-done
	}
}

// TestMakeCachedResponse_WireFormatIDMatchesQuery verifies that the packed
// wire bytes in a cached response carry the new query's ID, not the original
// cached ID. This is critical because dns.Msg.WriteTo only calls Pack when
// len(Data)==0, so MakeCachedResponse must explicitly re-pack after updating
// the ID.
func TestMakeCachedResponse_WireFormatIDMatchesQuery(t *testing.T) {
	c := New(100, 3600, 5, 0)

	// Store a response under query ID 1111.
	q1 := makeQuery("example.com", dns.TypeA)
	q1.ID = 1111
	resp := makeResp(q1, 300)
	resp.ID = 1111
	c.Put(q1, resp, false, false)

	entry, _ := c.Get(q1)
	if entry == nil {
		t.Fatal("expected cache hit")
	}

	// Retrieve with a different query ID.
	q2 := makeQuery("example.com", dns.TypeA)
	q2.ID = 2222

	cached := MakeCachedResponse(q2, entry)
	if cached == nil {
		t.Fatal("MakeCachedResponse returned nil")
	}

	// Struct field must be updated.
	if cached.ID != 2222 {
		t.Errorf("struct ID = %d, want 2222", cached.ID)
	}

	// The stored bytes carry the first client's ID. Data must be cleared so
	// that WriteTo packs the updated fields instead of sending stale bytes.
	if len(cached.Data) != 0 {
		t.Fatalf("Data must be cleared, got %d stale bytes", len(cached.Data))
	}
	if err := cached.Pack(); err != nil {
		t.Fatalf("Pack: %v", err)
	}
	wire := new(dns.Msg)
	wire.Data = make([]byte, len(cached.Data))
	copy(wire.Data, cached.Data)
	if err := wire.Unpack(); err != nil {
		t.Fatalf("Unpack cached Data: %v", err)
	}
	if wire.ID != 2222 {
		t.Errorf("wire-format ID = %d, want 2222 (WriteTo would send wrong ID)", wire.ID)
	}
}

// =============================================================================
// Background refresh tests
// =============================================================================

func TestNew_RenewPercent_Stored(t *testing.T) {
	c := New(100, 3600, 5, 10)
	if c.renewPercent != 10 {
		t.Errorf("expected renewPercent=10, got %d", c.renewPercent)
	}
	c2 := New(100, 3600, 5, 0)
	if c2.renewPercent != 0 {
		t.Errorf("expected renewPercent=0, got %d", c2.renewPercent)
	}
}

func TestGet_RefreshNotTriggeredWhenDisabled(t *testing.T) {
	c := New(100, 3600, 5, 0) // renewPercent=0 disables refresh

	var called bool
	c.SetRefreshFunc(func(_ *dns.Msg) { called = true })

	// Insert with very short TTL so it's within any threshold
	query := makeQuery("test.example.com", dns.TypeA)
	resp := makeResp(query, 1)
	c.Put(query, resp, false, false)

	c.Get(query)
	// Give goroutine time to potentially run (it should not)
	time.Sleep(50 * time.Millisecond)

	if called {
		t.Error("refresh func should not be called when renewPercent=0")
	}
}

func TestGet_RefreshTriggeredForBlockedEntry(t *testing.T) {
	// Blocked entries must also trigger background refresh so that upstream
	// block-status changes (domain unblocked or newly blocked) are detected
	// proactively rather than waiting for TTL expiry.
	// blockedTTL=1s, renewPercent=90 => threshold=0.9s.
	// After 0.95s sleep only ~0.05s remains, which is < threshold.
	c := New(100, 1, 1, 90)

	triggered := make(chan struct{}, 1)
	c.SetRefreshFunc(func(_ *dns.Msg) {
		select {
		case triggered <- struct{}{}:
		default:
		}
	})

	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := makeResp(query, 300)
	c.Put(query, resp, true, false) // blocked=true; TTL comes from blockedTTL=1s

	time.Sleep(950 * time.Millisecond) // ~0.05s remaining, below 0.9s threshold
	c.Get(query)

	select {
	case <-triggered:
		// Good: blocked entry triggered background refresh
	case <-time.After(500 * time.Millisecond):
		t.Error("expected refresh to be triggered for blocked entry")
	}
}

func TestGet_RefreshBoolReturnValues(t *testing.T) {
	// Verify that the second return value of Get correctly signals whether a
	// new background refresh goroutine was launched.
	c := New(100, 3600, 1, 90) // renewPercent=90, min_ttl=1s

	done := make(chan struct{}, 2)
	c.SetRefreshFunc(func(_ *dns.Msg) { done <- struct{}{} })

	query := makeQuery("bool-check.example.com", dns.TypeA)
	resp := makeResp(query, 2) // 2s TTL, threshold = 1.8s
	c.Put(query, resp, false, false)

	// Immediately after insertion: well above threshold, no refresh.
	_, triggered := c.Get(query)
	if triggered {
		t.Error("expected false when entry is fresh (above threshold)")
	}

	// Past threshold: should return true.
	time.Sleep(1900 * time.Millisecond)
	_, triggered = c.Get(query)
	if !triggered {
		t.Error("expected true when refresh was launched")
	}
	<-done // drain goroutine
}

func TestGet_RefreshAlreadyInFlightReturnsFalse(t *testing.T) {
	// When a refresh is already in flight for a key, subsequent Gets must
	// return false (not launch a second goroutine).
	c := New(100, 3600, 1, 99)

	blocker := make(chan struct{})
	c.SetRefreshFunc(func(_ *dns.Msg) { <-blocker })

	query := makeQuery("inflight.example.com", dns.TypeA)
	resp := makeResp(query, 1)
	c.Put(query, resp, false, false)
	time.Sleep(600 * time.Millisecond) // past threshold

	// First Get launches the goroutine.
	_, first := c.Get(query)
	if !first {
		t.Error("expected true for first refresh trigger")
	}

	// Second Get: refresh already in flight, must return false.
	_, second := c.Get(query)
	if second {
		t.Error("expected false when refresh is already in-flight")
	}

	close(blocker)
	time.Sleep(50 * time.Millisecond)
}

func TestGet_RefreshTriggeredAtThreshold(t *testing.T) {
	// Use a 2s TTL entry and renewPercent=90 so the threshold is 1.8s.
	// We sleep 1.9s, meaning ~0.1s remaining < 1.8s threshold.
	c := New(100, 3600, 5, 90)

	triggered := make(chan struct{}, 1)
	c.SetRefreshFunc(func(_ *dns.Msg) {
		select {
		case triggered <- struct{}{}:
		default:
		}
	})

	query := makeQuery("threshold.example.com", dns.TypeA)
	resp := makeResp(query, 2)
	c.Put(query, resp, false, false)

	time.Sleep(1900 * time.Millisecond) // 0.1s remaining, should be below 90% threshold

	c.Get(query)

	select {
	case <-triggered:
		// Good: refresh was triggered
	case <-time.After(500 * time.Millisecond):
		t.Error("expected refresh to be triggered within 500ms")
	}
}

func TestGet_RefreshNotTriggeredWhenAboveThreshold(t *testing.T) {
	// Use a long TTL and small renewPercent so the threshold is far away.
	c := New(100, 3600, 5, 10) // 10% of 300s = 30s threshold

	var called bool
	c.SetRefreshFunc(func(_ *dns.Msg) { called = true })

	query := makeQuery("above.example.com", dns.TypeA)
	resp := makeResp(query, 300) // 300s TTL, 30s threshold
	c.Put(query, resp, false, false)

	c.Get(query) // well above threshold, no refresh
	time.Sleep(50 * time.Millisecond)

	if called {
		t.Error("refresh func should not be called when well above threshold")
	}
}

func TestGet_RefreshDeduplication(t *testing.T) {
	// Multiple concurrent Gets should only trigger one refresh goroutine.
	c := New(100, 3600, 5, 99)

	callCount := make(chan struct{}, 100)
	slowRefresh := make(chan struct{})
	c.SetRefreshFunc(func(_ *dns.Msg) {
		callCount <- struct{}{}
		<-slowRefresh // block until test unblocks
	})

	query := makeQuery("dedup.example.com", dns.TypeA)
	resp := makeResp(query, 1)
	c.Put(query, resp, false, false)
	time.Sleep(600 * time.Millisecond) // let entry get close to expiry

	// Fire multiple concurrent Gets
	for i := 0; i < 10; i++ {
		c.Get(query)
	}
	// Allow first goroutine to start
	time.Sleep(50 * time.Millisecond)
	close(slowRefresh) // unblock all

	// Wait for goroutines to drain
	time.Sleep(100 * time.Millisecond)

	n := len(callCount)
	if n != 1 {
		t.Errorf("expected exactly 1 refresh call (deduplication), got %d", n)
	}
}

func TestGet_RefreshRetriggeredAfterCompletion(t *testing.T) {
	// After one refresh completes, the next eligible Get should trigger again.
	c := New(100, 3600, 5, 99)

	callCount := 0
	done := make(chan struct{}, 10)
	c.SetRefreshFunc(func(_ *dns.Msg) {
		callCount++
		done <- struct{}{}
	})

	query := makeQuery("retrigger.example.com", dns.TypeA)
	resp := makeResp(query, 1)
	c.Put(query, resp, false, false)
	time.Sleep(600 * time.Millisecond)

	// First trigger
	c.Get(query)
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("first refresh did not complete")
	}

	// Wait a bit then trigger again (entry hasn't expired yet, still near threshold)
	time.Sleep(10 * time.Millisecond)
	c.Get(query)
	select {
	case <-done:
		if callCount != 2 {
			t.Errorf("expected 2 refresh calls after re-trigger, got %d", callCount)
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("second refresh did not complete")
	}
}

func TestGet_RefreshNonCacheableKeepsOldEntry(t *testing.T) {
	// When the refresh func does NOT call Put (simulating non-cacheable result),
	// the old cache entry should remain valid.
	c := New(100, 3600, 5, 99)

	query := makeQuery("noncacheable.example.com", dns.TypeA)
	resp := makeResp(query, 2)
	c.Put(query, resp, false, false)

	// Refresh func does nothing (simulates non-cacheable upstream response)
	done := make(chan struct{}, 1)
	c.SetRefreshFunc(func(_ *dns.Msg) {
		done <- struct{}{}
		// deliberately does NOT call c.Put
	})

	time.Sleep(1800 * time.Millisecond) // get close to boundary

	entry, _ := c.Get(query) // should trigger refresh but keep old entry
	if entry == nil {
		t.Fatal("old cache entry should still be valid while refresh is pending")
	}

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("refresh func not called")
	}
	time.Sleep(50 * time.Millisecond)

	// Old entry still there (refresh didn't update it)
	entry2, _ := c.Get(query)
	if entry2 == nil {
		t.Error("old entry should remain after non-cacheable refresh")
	}
}

func TestGet_RefreshSuccessUpdatesEntry(t *testing.T) {
	// When the refresh func calls Put with a longer TTL, the new entry is served.
	c := New(100, 3600, 5, 99)

	query := makeQuery("refresh-success.example.com", dns.TypeA)
	oldResp := makeResp(query, 2)
	c.Put(query, oldResp, false, false)

	done := make(chan struct{}, 1)
	c.SetRefreshFunc(func(q *dns.Msg) {
		newResp := makeResp(q, 300) // fresh long TTL
		c.Put(q, newResp, false, false)
		done <- struct{}{}
	})

	time.Sleep(1800 * time.Millisecond)
	c.Get(query) // triggers refresh

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("refresh func not called")
	}
	time.Sleep(50 * time.Millisecond)

	// New entry should have longer TTL remaining
	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("entry should exist after successful refresh")
	}
	remaining := time.Until(entry.ExpiresAt)
	if remaining < 250*time.Second {
		t.Errorf("expected refreshed entry to have ~300s TTL, remaining=%s", remaining)
	}
}

func TestFlush_ClearsRefreshingState(t *testing.T) {
	c := New(100, 3600, 5, 99)

	// Simulate a key being in refreshing state
	c.refreshing.Store("example.com./A/IN", struct{}{})

	// Verify it's tracked
	_, tracked := c.refreshing.Load("example.com./A/IN")
	if !tracked {
		t.Fatal("expected key to be tracked before flush")
	}

	c.Flush()

	// After flush, refreshing state should be cleared
	_, tracked = c.refreshing.Load("example.com./A/IN")
	if tracked {
		t.Error("refreshing state should be cleared after Flush")
	}
}

func TestCloneMsg_RoundTrip(t *testing.T) {
	original := makeQuery("clone.example.com", dns.TypeA)
	clone := cloneMsg(original)
	if clone == nil {
		t.Fatal("cloneMsg returned nil")
	}
	if clone == original {
		t.Fatal("cloneMsg returned same pointer")
	}
	if len(clone.Question) == 0 {
		t.Fatal("cloned message has no questions")
	}
	if clone.Question[0].Header().Name != original.Question[0].Header().Name {
		t.Error("cloned message has wrong question name")
	}
}

func TestCloneMsg_nil(t *testing.T) {
	if cloneMsg(nil) != nil {
		t.Error("cloneMsg(nil) should return nil")
	}
}

// doQuery builds a DO=1 query the way one arrives off the wire. Msg.Unpack
// decomposes the OPT record into the message-level UDPSize and Security
// fields, so a hand-appended *dns.OPT in Pseudo is a shape no client can send
// and would not exercise the real DO detection path.
func doQuery(t *testing.T, name string, qtype uint16) *dns.Msg {
	t.Helper()
	q := makeQuery(name, qtype)
	q.UDPSize = 4096
	q.Security = true
	if err := q.Pack(); err != nil {
		t.Fatalf("pack DO query: %v", err)
	}
	out := new(dns.Msg)
	out.Data = append([]byte(nil), q.Data...)
	if err := out.Unpack(); err != nil {
		t.Fatalf("unpack DO query: %v", err)
	}
	return out
}

// TestCacheKey_DOBitShared pins that DO=0 and DO=1 queries share one entry.
// Upstreams are always asked with DO=1, so the stored answer is the same for
// both; what a client without DO is sent is cut down when the reply is
// written, not by keeping a second copy (RFC 3225 s3: "cached data MUST NOT
// be modified"; RFC 4035 s4.5 indexes the entry by <QNAME, QTYPE, QCLASS>).
func TestCacheKey_DOBitShared(t *testing.T) {
	for _, doFirst := range []bool{false, true} {
		c := New(100, 3600, 5, 0)
		plain := makeQuery("dnssec.example.com", dns.TypeA)
		signed := doQuery(t, "dnssec.example.com", dns.TypeA)
		first, second := plain, signed
		if doFirst {
			first, second = signed, plain
		}

		c.Put(first, makeResp(first, 300), false, false)
		if entry, _ := c.Get(second); entry == nil {
			t.Errorf("doFirst=%v: the other DO value missed the entry", doFirst)
		}
		if got := cacheKey(plain); got != cacheKey(signed) || got != "dnssec.example.com./A/IN" {
			t.Errorf("keys %q and %q, want both dnssec.example.com./A/IN", cacheKey(plain), cacheKey(signed))
		}
		c.Put(second, makeResp(second, 300), false, false)
		if c.Len() != 1 {
			t.Errorf("doFirst=%v: %d entries, want 1", doFirst, c.Len())
		}
	}
}

// TestCachePut_DNSSECFlagFromContent pins that an entry's DNSSEC flag says
// whether the stored response carries DNSSEC data (RRSIG records or AD=1),
// as the cache.dnssec log field documents, and not which client's DO bit
// happened to fill the shared entry.
func TestCachePut_DNSSECFlagFromContent(t *testing.T) {
	signedResp := func(q *dns.Msg) *dns.Msg {
		r := makeResp(q, 300)
		r.Answer = append(r.Answer, &dns.RRSIG{
			Hdr:   dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
			RRSIG: rdata.RRSIG{TypeCovered: dns.TypeA, Algorithm: 8, Labels: 3, OrigTTL: 300, SignerName: "example.com."},
		})
		return r
	}
	validated := func(q *dns.Msg) *dns.Msg {
		r := makeResp(q, 300)
		r.AuthenticatedData = true
		return r
	}
	for _, tc := range []struct {
		name string
		resp func(*dns.Msg) *dns.Msg
		want bool
	}{
		{"plain", func(q *dns.Msg) *dns.Msg { return makeResp(q, 300) }, false},
		{"rrsig", signedResp, true},
		{"ad", validated, true},
	} {
		for _, do := range []bool{false, true} {
			c := New(100, 3600, 5, 0)
			q := makeQuery("flag.example.com", dns.TypeA)
			if do {
				q = doQuery(t, "flag.example.com", dns.TypeA)
			}
			c.Put(q, tc.resp(q), false, false)
			entry, _ := c.Get(q)
			if entry == nil {
				t.Fatalf("%s DO=%v: not cached", tc.name, do)
			}
			if entry.DNSSEC != tc.want {
				t.Errorf("%s DO=%v: DNSSEC=%v, want %v", tc.name, do, entry.DNSSEC, tc.want)
			}
		}
	}
}

// =============================================================================
// F-01: Cache key collision tests for unknown RR types/classes
// =============================================================================

// TestCacheKey_UnknownTypesAreDistinct verifies that two queries with different
// unknown RR types produce distinct cache keys and do not collide.
func TestCacheKey_UnknownTypesAreDistinct(t *testing.T) {
	c := New(100, 3600, 5, 0)

	// Use two different unknown type numbers -- must construct manually
	// since dnsutil.SetQuestion returns nil for unknown types.
	q1 := new(dns.Msg)
	q1.ID = dns.ID()
	q1.RecursionDesired = true
	q1.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: "unknown.example.com.", Class: dns.ClassINET},
		RFC3597: rdata.RFC3597{RRType: 65534},
	}}

	q2 := new(dns.Msg)
	q2.ID = dns.ID()
	q2.RecursionDesired = true
	q2.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: "unknown.example.com.", Class: dns.ClassINET},
		RFC3597: rdata.RFC3597{RRType: 65533},
	}}

	resp1 := dnsmsg.NewReply(q1)
	c.Put(q1, resp1, false, false)

	// q2 should miss; it must not collide with q1.
	if entry, _ := c.Get(q2); entry != nil {
		t.Error("different unknown types must not share cache entries")
	}

	resp2 := dnsmsg.NewReply(q2)
	c.Put(q2, resp2, false, false)

	if c.Len() != 2 {
		t.Errorf("expected 2 entries for distinct unknown types, got %d", c.Len())
	}
}

// TestCacheKey_UnknownClassesAreDistinct verifies that unknown DNS classes
// produce distinct cache keys.
func TestCacheKey_UnknownClassesAreDistinct(t *testing.T) {
	c := New(100, 3600, 5, 0)

	q1 := new(dns.Msg)
	q1.ID = 1
	q1.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: "classtest.example.com.", Class: 65534},
		RFC3597: rdata.RFC3597{RRType: dns.TypeA},
	}}

	q2 := new(dns.Msg)
	q2.ID = 2
	q2.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: "classtest.example.com.", Class: 65533},
		RFC3597: rdata.RFC3597{RRType: dns.TypeA},
	}}

	resp1 := dnsmsg.NewReply(q1)
	c.Put(q1, resp1, false, false)

	if entry, _ := c.Get(q2); entry != nil {
		t.Error("different unknown classes must not share cache entries")
	}
}

// TestCacheKey_KnownVsUnknownType verifies that a known type like A (1) and
// an unknown type produce separate cache keys with non-empty type components.
func TestCacheKey_KnownVsUnknownType(t *testing.T) {
	c := New(100, 3600, 5, 0)

	qKnown := makeQuery("mixed.example.com", dns.TypeA)
	qUnknown := new(dns.Msg)
	qUnknown.ID = dns.ID()
	qUnknown.RecursionDesired = true
	qUnknown.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: "mixed.example.com.", Class: dns.ClassINET},
		RFC3597: rdata.RFC3597{RRType: 65500},
	}}

	resp := makeResp(qKnown, 300)
	c.Put(qKnown, resp, false, false)

	if entry, _ := c.Get(qUnknown); entry != nil {
		t.Error("known vs unknown type must not share cache entries")
	}
}

// TestCache_GetPut_UnknownTypeNoCollision is a round-trip test storing and
// retrieving entries with unknown RR types.
func makeUnknownQuery(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.ID = dns.ID()
	q.RecursionDesired = true
	q.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET},
		RFC3597: rdata.RFC3597{RRType: qtype},
	}}
	return q
}

func TestCache_GetPut_UnknownTypeNoCollision(t *testing.T) {
	c := New(100, 3600, 5, 0)

	for _, qtype := range []uint16{65534, 65533, 65000, 64000} {
		q := makeUnknownQuery("rr-test.example.com", qtype)
		resp := dnsmsg.NewReply(q)
		c.Put(q, resp, false, false)
	}

	if c.Len() != 4 {
		t.Errorf("expected 4 entries for 4 distinct unknown types, got %d", c.Len())
	}

	for _, qtype := range []uint16{65534, 65533, 65000, 64000} {
		q := makeUnknownQuery("rr-test.example.com", qtype)
		if entry, _ := c.Get(q); entry == nil {
			t.Errorf("cache miss for unknown type %d", qtype)
		}
	}
}

// =============================================================================
// F-07: Negative caching TTL tests
// =============================================================================

// TestComputeTTL_NXDOMAINWithSOA verifies that NXDOMAIN responses with SOA
// records use the SOA TTL for cache duration.
func TestComputeTTL_NXDOMAINWithSOA(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("nxdomain.example.com", dns.TypeA)
	resp := dnsmsg.NewReply(query)
	resp.Rcode = dns.RcodeNameError
	resp.Ns = append(resp.Ns, &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900},
	})

	ttl := c.computeTTL(resp, false)
	if ttl < 5*time.Second {
		t.Errorf("expected TTL >= minTTL for NXDOMAIN with SOA, got %v", ttl)
	}
	// SOA TTL is 900s, should be used as basis.
	if ttl > 901*time.Second {
		t.Errorf("expected TTL <= 901s from SOA, got %v", ttl)
	}
}

// TestComputeTTL_NoRecords verifies fallback to minTTL when no records present.
func TestComputeTTL_NoRecords(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("nodata.example.com", dns.TypeA)
	resp := dnsmsg.NewReply(query)

	ttl := c.computeTTL(resp, false)
	if ttl != 5*time.Second {
		t.Errorf("expected minTTL fallback (5s) for no-record response, got %v", ttl)
	}
}

// TestComputeTTL_Blocked verifies blocked responses use blockedTTL.
func TestComputeTTL_Blocked(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := makeResp(query, 300)

	ttl := c.computeTTL(resp, true)
	if ttl != 3600*time.Second {
		t.Errorf("expected blockedTTL (3600s) for blocked resp, got %v", ttl)
	}
}

// TestComputeTTL_MinTTLFloor verifies that minTTL floor is enforced.
func TestComputeTTL_MinTTLFloor(t *testing.T) {
	c := New(100, 3600, 60, 0) // minTTL=60s

	query := makeQuery("short-ttl.example.com", dns.TypeA)
	resp := makeResp(query, 5) // 5s TTL, below minTTL

	ttl := c.computeTTL(resp, false)
	if ttl != 60*time.Second {
		t.Errorf("expected minTTL floor (60s), got %v", ttl)
	}
}

// TestComputeTTL_MultipleRecords verifies minimum TTL is used across records.
func TestComputeTTL_MultipleRecords(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("multi.example.com", dns.TypeA)
	resp := dnsmsg.NewReply(query)
	resp.Answer = append(resp.Answer,
		&dns.A{
			Hdr: dns.Header{Name: "multi.example.com.", Class: dns.ClassINET, TTL: 300},
		},
		&dns.A{
			Hdr: dns.Header{Name: "multi.example.com.", Class: dns.ClassINET, TTL: 60},
		},
	)

	ttl := c.computeTTL(resp, false)
	if ttl != 60*time.Second {
		t.Errorf("expected min TTL (60s), got %v", ttl)
	}
}

// =============================================================================
// Eviction tests
// =============================================================================

// TestEvictOldest_PrefersExpired verifies that eviction first removes expired
// entries before falling back to earliest-expiring.
func TestEvictOldest_PrefersExpired(t *testing.T) {
	c := New(3, 1, 1, 0)

	// Insert 3 entries with very short TTLs
	for i := 0; i < 3; i++ {
		q := makeQuery(fmt.Sprintf("evict%d.example.com", i), dns.TypeA)
		r := makeResp(q, 1)
		c.Put(q, r, false, false)
	}

	// Wait for entries to expire
	time.Sleep(1200 * time.Millisecond)

	// Insert a new entry; should evict an expired one
	q := makeQuery("new.example.com", dns.TypeA)
	r := makeResp(q, 300)
	c.Put(q, r, false, false)

	if c.Len() > 3 {
		t.Errorf("expected at most 3 entries after eviction, got %d", c.Len())
	}

	// The new entry should be retrievable
	if entry, _ := c.Get(q); entry == nil {
		t.Error("new entry should be in cache after eviction")
	}
}

// =============================================================================
// Concurrent safety tests
// =============================================================================

// TestConcurrentPutGetFlush verifies no races under mixed operations.
func TestConcurrentPutGetFlush(t *testing.T) {
	c := New(100, 3600, 5, 25)
	c.SetRefreshFunc(func(q *dns.Msg) {
		resp := makeResp(q, 300)
		c.Put(q, resp, false, false)
	})

	done := make(chan struct{})

	// Writers
	for i := 0; i < 5; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 50; j++ {
				q := makeQuery(fmt.Sprintf("cc%d-%d.example.com", n, j), dns.TypeA)
				r := makeResp(q, 300)
				c.Put(q, r, j%3 == 0, false)
			}
		}(i)
	}

	// Readers
	for i := 0; i < 5; i++ {
		go func(n int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 50; j++ {
				q := makeQuery(fmt.Sprintf("cc%d-%d.example.com", n, j), dns.TypeA)
				entry, _ := c.Get(q)
				if entry != nil {
					_ = MakeCachedResponse(q, entry)
				}
			}
		}(i)
	}

	// Flusher
	go func() {
		defer func() { done <- struct{}{} }()
		time.Sleep(10 * time.Millisecond)
		c.Flush()
	}()

	for i := 0; i < 11; i++ {
		<-done
	}
}

// =============================================================================
// Whitelisted entry tests
// =============================================================================

func TestPutGet_WhitelistedEntry(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("safe.example.com", dns.TypeA)
	resp := makeResp(query, 300)

	c.Put(query, resp, false, true) // whitelisted=true

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit for whitelisted entry")
	}
	if !entry.Whitelisted {
		t.Error("entry should be flagged as whitelisted")
	}
	if entry.Blocked {
		t.Error("whitelisted entry should not be blocked")
	}
}

func TestPutGet_WhitelistedFalseByDefault(t *testing.T) {
	c := New(100, 3600, 5, 0)

	query := makeQuery("normal.example.com", dns.TypeA)
	resp := makeResp(query, 300)
	c.Put(query, resp, false, false)

	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("expected cache hit")
	}
	if entry.Whitelisted {
		t.Error("non-whitelisted entry should have Whitelisted=false")
	}
}

func TestPutGet_WhitelistedOverwritesBlocked(t *testing.T) {
	// A whitelisted Put overwrites a previously blocked entry.
	c := New(100, 3600, 5, 0)

	query := makeQuery("flip.example.com", dns.TypeA)
	resp := makeResp(query, 300)

	c.Put(query, resp, true, false) // blocked
	entry1, _ := c.Get(query)
	if entry1 == nil || !entry1.Blocked {
		t.Fatal("expected blocked entry")
	}

	c.Put(query, resp, false, true) // now whitelisted
	entry2, _ := c.Get(query)
	if entry2 == nil {
		t.Fatal("expected cache hit after overwrite")
	}
	if entry2.Blocked {
		t.Error("entry should no longer be blocked after whitelist overwrite")
	}
	if !entry2.Whitelisted {
		t.Error("entry should be whitelisted after whitelist overwrite")
	}
}

// =============================================================================
// InvalidateIf tests
// =============================================================================

func TestInvalidateIf_RemovesMatchingEntries(t *testing.T) {
	c := New(100, 3600, 5, 0)

	q1 := makeQuery("remove.example.com", dns.TypeA)
	q2 := makeQuery("keep.example.com", dns.TypeA)
	q3 := makeQuery("also-remove.example.com", dns.TypeA)

	c.Put(q1, makeResp(q1, 300), false, true)  // whitelisted
	c.Put(q2, makeResp(q2, 300), false, false) // not whitelisted
	c.Put(q3, makeResp(q3, 300), false, true)  // whitelisted

	removed := c.InvalidateIf(func(_ string, entry *Entry) bool {
		return entry.Whitelisted
	})

	if removed != 2 {
		t.Errorf("expected 2 entries removed, got %d", removed)
	}
	if c.Len() != 1 {
		t.Errorf("expected 1 entry remaining, got %d", c.Len())
	}
	if entry, _ := c.Get(q1); entry != nil {
		t.Error("whitelisted entry q1 should have been removed")
	}
	if entry, _ := c.Get(q3); entry != nil {
		t.Error("whitelisted entry q3 should have been removed")
	}
	if entry, _ := c.Get(q2); entry == nil {
		t.Error("non-whitelisted entry q2 should be preserved")
	}
}

func TestInvalidateIf_PreservesNonMatchingEntries(t *testing.T) {
	c := New(100, 3600, 5, 0)

	q := makeQuery("normal.example.com", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)

	removed := c.InvalidateIf(func(_ string, entry *Entry) bool {
		return entry.Whitelisted // nothing is whitelisted
	})

	if removed != 0 {
		t.Errorf("expected 0 removals, got %d", removed)
	}
	if c.Len() != 1 {
		t.Errorf("expected 1 entry, got %d", c.Len())
	}
}

func TestInvalidateIf_EmptyCache(t *testing.T) {
	c := New(100, 3600, 5, 0)
	removed := c.InvalidateIf(func(_ string, _ *Entry) bool { return true })
	if removed != 0 {
		t.Errorf("empty cache: expected 0 removals, got %d", removed)
	}
}

func TestInvalidateIf_ReturnsCount(t *testing.T) {
	c := New(100, 3600, 5, 0)
	for i := 0; i < 10; i++ {
		q := makeQuery(fmt.Sprintf("d%d.example.com", i), dns.TypeA)
		c.Put(q, makeResp(q, 300), false, false)
	}
	removed := c.InvalidateIf(func(_ string, _ *Entry) bool { return true })
	if removed != 10 {
		t.Errorf("expected 10 removals, got %d", removed)
	}
	if c.Len() != 0 {
		t.Errorf("expected empty cache after removing all, got %d", c.Len())
	}
}

func TestInvalidateIf_DomainNamePassedToPredicateHasFQDN(t *testing.T) {
	c := New(100, 3600, 5, 0)
	q := makeQuery("example.com", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)

	var seenName string
	c.InvalidateIf(func(name string, _ *Entry) bool {
		seenName = name
		return false
	})
	// Cache key lowercases and stores the FQDN with trailing dot.
	if seenName != "example.com." {
		t.Errorf("expected FQDN 'example.com.' passed to predicate, got %q", seenName)
	}
}

func TestInvalidateIf_BlockedEntryRemoval(t *testing.T) {
	c := New(100, 3600, 5, 0)

	q := makeQuery("blocked.example.com", dns.TypeA)
	c.Put(q, makeResp(q, 300), true, false) // blocked

	removed := c.InvalidateIf(func(_ string, entry *Entry) bool {
		return entry.Blocked
	})
	if removed != 1 {
		t.Errorf("expected 1 blocked entry removed, got %d", removed)
	}
}

func TestKeyDomain(t *testing.T) {
	tests := []struct {
		key  string
		want string
	}{
		{"example.com./A/IN", "example.com."},
		{"example.com./A/IN/CD", "example.com."},
		{"example.com./A/IN/ECS=8.8.4.0/24", "example.com."},
		{"example.com.", "example.com."},
		{"", ""},
	}
	for _, tt := range tests {
		got := keyDomain(tt.key)
		if got != tt.want {
			t.Errorf("keyDomain(%q) = %q, want %q", tt.key, got, tt.want)
		}
	}
}

// wireRoundTripName packs a question name and unpacks it again, so the test
// sees exactly the bytes a client would put on the wire. The library copies
// question labels verbatim without escaping, so non-ASCII octets survive.
func wireRoundTripName(t *testing.T, name string) *dns.Msg {
	t.Helper()
	m := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA)
	if m == nil {
		t.Fatalf("SetQuestion(%q) = nil", name)
	}
	if err := m.Pack(); err != nil {
		t.Fatalf("pack %q: %v", name, err)
	}
	got := new(dns.Msg)
	got.Data = append([]byte(nil), m.Data...)
	if err := got.Unpack(); err != nil {
		t.Fatalf("unpack %q: %v", name, err)
	}
	return got
}

// TestCacheKeyFoldsASCIIOnly pins RFC 4343 case folding: only the 26 ASCII
// letters are case-insensitive in a DNS name. Unicode-aware folding would map
// U+212A KELVIN SIGN to 'k' and U+0130 to 'i', letting any client store a
// response under the cache key of a domain it does not control.
func TestCacheKeyFoldsASCIIOnly(t *testing.T) {
	victim := cacheKey(wireRoundTripName(t, "bank.com."))

	// U+212A KELVIN SIGN in place of 'k': a distinct wire name that Unicode
	// folding would collapse onto "bank.com".
	if got := cacheKey(wireRoundTripName(t, "ban\u212a.com.")); got == victim {
		t.Errorf("U+212A collides with ASCII 'k': both keyed %q", victim)
	}

	// U+0130 LATIN CAPITAL LETTER I WITH DOT ABOVE folds to 'i' under Unicode.
	if got, want := cacheKey(wireRoundTripName(t, "wik\u0130.com.")), cacheKey(wireRoundTripName(t, "wiki.com.")); got == want {
		t.Errorf("U+0130 collides with ASCII 'i': both keyed %q", want)
	}

	// ASCII case-insensitivity must still hold.
	if got := cacheKey(wireRoundTripName(t, "BaNk.CoM.")); got != victim {
		t.Errorf("ASCII case folding regressed: got %q, want %q", got, victim)
	}
}

// TestEviction_HeapTracksReplaceAndInvalidate verifies that the expiry heap
// stays in step with the entry map: replacing a key moves its expiry instead
// of adding a second slot, replacing never evicts, and invalidated keys are
// never chosen for eviction.
func TestEviction_HeapTracksReplaceAndInvalidate(t *testing.T) {
	c := New(3, 3600, 1, 0)
	qa, qb, qc, qd := makeQuery("a.example.", dns.TypeA), makeQuery("b.example.", dns.TypeA),
		makeQuery("c.example.", dns.TypeA), makeQuery("d.example.", dns.TypeA)

	c.Put(qa, makeResp(qa, 100), false, false)
	c.Put(qb, makeResp(qb, 200), false, false)
	c.Put(qc, makeResp(qc, 300), false, false)

	// Replacing a key at capacity must not evict anything, and must move "a"
	// from the earliest expiry to the latest.
	c.Put(qa, makeResp(qa, 900), false, false)
	if c.Len() != 3 {
		t.Fatalf("Len after replace = %d, want 3", c.Len())
	}
	if len(c.expiry) != c.Len() {
		t.Fatalf("heap size %d != entry count %d after replace", len(c.expiry), c.Len())
	}

	// "b" now has the earliest expiry and must be the one evicted.
	c.Put(qd, makeResp(qd, 400), false, false)
	if e, _ := c.Get(qb); e != nil {
		t.Error("b should have been evicted (earliest expiry)")
	}
	for _, q := range []*dns.Msg{qa, qc, qd} {
		if e, _ := c.Get(q); e == nil {
			t.Errorf("%s should still be cached", q.Question[0].Header().Name)
		}
	}

	// Invalidate "c", then fill up again: the next eviction must not pick a
	// slot that no longer has an entry.
	if n := c.InvalidateIf(func(name string, _ *Entry) bool { return name == "c.example." }); n != 1 {
		t.Fatalf("InvalidateIf removed %d, want 1", n)
	}
	if len(c.expiry) != c.Len() {
		t.Fatalf("heap size %d != entry count %d after invalidate", len(c.expiry), c.Len())
	}
	c.Put(qb, makeResp(qb, 500), false, false)
	c.Put(qc, makeResp(qc, 600), false, false) // at capacity: evicts d (400)
	if e, _ := c.Get(qd); e != nil {
		t.Error("d should have been evicted (earliest remaining expiry)")
	}
	if c.Len() != 3 || len(c.expiry) != 3 {
		t.Errorf("Len=%d heap=%d, want 3 and 3", c.Len(), len(c.expiry))
	}

	c.Flush()
	if c.Len() != 0 || len(c.expiry) != 0 {
		t.Errorf("after Flush: Len=%d heap=%d, want 0 and 0", c.Len(), len(c.expiry))
	}
}

// TestCacheKey_CDSegregated pins RFC 4035 s4.7: an answer fetched with
// checking disabled (CD=1) skipped upstream DNSSEC validation and must not be
// served to CD=0 clients, which rely on the upstream refusing bogus data.
func TestCacheKey_CDSegregated(t *testing.T) {
	c := New(100, 3600, 1, 0)
	cdQuery := makeQuery("signed.example.com", dns.TypeA)
	cdQuery.CheckingDisabled = true
	c.Put(cdQuery, makeResp(cdQuery, 300), false, false)

	plain := makeQuery("signed.example.com", dns.TypeA)
	if e, _ := c.Get(plain); e != nil {
		t.Fatal("a CD=1 answer must not be served to a CD=0 query")
	}
	if e, _ := c.Get(cdQuery); e == nil {
		t.Fatal("a CD=1 query must hit its own entry")
	}
	if got := keyDomain(cacheKey(cdQuery)); got != "signed.example.com." {
		t.Errorf("keyDomain = %q, want the bare name", got)
	}
}

// TestSetKeyExtra pins that a key segment separates entries only for the
// queries it returns one for.
func TestSetKeyExtra(t *testing.T) {
	c := New(100, 3600, 1, 0)
	c.SetKeyExtra(func(q *dns.Msg) string {
		if q.ID == 1 {
			return "tag=a"
		}
		return ""
	})
	tagged := makeQuery("example.com", dns.TypeA)
	tagged.ID = 1
	plain := makeQuery("example.com", dns.TypeA)
	plain.ID = 2

	c.Put(tagged, makeResp(tagged, 300), false, false)
	if e, _ := c.Get(plain); e != nil {
		t.Fatal("an entry stored under a key segment must not serve other queries")
	}
	if e, _ := c.Get(tagged); e == nil {
		t.Fatal("a query must hit the entry stored under its own key segment")
	}
	c.Put(plain, makeResp(plain, 300), false, false)
	if c.Len() != 2 {
		t.Errorf("Len = %d, want 2 separate entries", c.Len())
	}
	if n := c.InvalidateIf(func(name string, _ *Entry) bool { return name == "example.com." }); n != 2 {
		t.Errorf("InvalidateIf by name removed %d entries, want both", n)
	}
}

// TestNew_DefaultMinTTLIs1800 verifies the server-side floor default: a 60s
// answer is kept 1800s.
// Only a negative value (rejected by Validate) falls back to the defaults.
func TestNew_DefaultMinTTLIs1800(t *testing.T) {
	c := New(100, -1, -1, 0)
	query := makeQuery("short.example.com", dns.TypeA)
	if ttl := c.computeTTL(makeResp(query, 60), false); ttl != 1800*time.Second {
		t.Errorf("computeTTL(60s answer) = %v, want 1800s", ttl)
	}
	if ttl := c.computeTTL(makeResp(query, 86400), false); ttl != 86400*time.Second {
		t.Errorf("computeTTL(86400s answer) = %v, want 86400s", ttl)
	}
	if ttl := c.computeTTL(makeResp(query, 60), true); ttl != 86400*time.Second {
		t.Errorf("computeTTL(blocked) = %v, want 86400s", ttl)
	}
}

// TestTimeLeft verifies the seconds an entry has left, at least 1.
func TestTimeLeft(t *testing.T) {
	now := time.Now()
	cases := []struct {
		expires time.Time
		want    uint32
	}{
		{now.Add(1800*time.Second + 500*time.Millisecond), 1800},
		{now.Add(500 * time.Millisecond), 1},
		{now.Add(-time.Hour), 1},
	}
	for _, tc := range cases {
		if got := TimeLeft(&Entry{ExpiresAt: tc.expires}); got != tc.want {
			t.Errorf("TimeLeft(%v from now) = %d, want %d", time.Until(tc.expires).Round(time.Second), got, tc.want)
		}
	}
}

// TestMakeCachedResponse_CapsAtTimeLeft verifies a hit never carries a TTL
// above the time the entry has left, and keeps a lower one.
func TestMakeCachedResponse_CapsAtTimeLeft(t *testing.T) {
	c := New(100, 3600, 5, 0)
	query := makeQuery("cap.example.com", dns.TypeA)
	c.Put(query, makeResp(query, 86400), false, false)
	entry, _ := c.Get(query)
	if entry == nil {
		t.Fatal("not cached")
	}
	entry.ExpiresAt = time.Now().Add(700*time.Second + 500*time.Millisecond)
	if got := MakeCachedResponse(query, entry).Answer[0].Header().TTL; got != 700 {
		t.Errorf("TTL = %d, want 700", got)
	}
	entry.ExpiresAt = time.Now().Add(90000 * time.Second)
	if got := MakeCachedResponse(query, entry).Answer[0].Header().TTL; got != 86400 {
		t.Errorf("TTL = %d, want the stored 86400", got)
	}
}

// TestNew_ZeroTTLSettingsAreLiteral verifies min_ttl 0 means no floor and
// blocked_ttl 0 means blocked replies are not cached.
func TestNew_ZeroTTLSettingsAreLiteral(t *testing.T) {
	c := New(100, 0, 0, 0)
	query := makeQuery("zero.example.com", dns.TypeA)
	if ttl := c.computeTTL(makeResp(query, 60), false); ttl != 60*time.Second {
		t.Errorf("computeTTL(60s answer) with min_ttl 0 = %v, want 60s", ttl)
	}
	if ttl := c.computeTTL(makeResp(query, 60), true); ttl != 0 {
		t.Errorf("computeTTL(blocked) with blocked_ttl 0 = %v, want 0", ttl)
	}
}

// TestPut_ZeroLifetimeNotStored verifies a zero lifetime stores nothing, so
// an already-expired entry cannot take a slot or evict a live one.
func TestPut_ZeroLifetimeNotStored(t *testing.T) {
	c := New(1, 0, 0, 0)
	live := makeQuery("live.example.com", dns.TypeA)
	if !c.Put(live, makeResp(live, 300), false, false) {
		t.Fatal("Put of a 300s answer reported not stored")
	}

	zero := makeQuery("zero.example.com", dns.TypeA)
	if c.Put(zero, makeResp(zero, 0), false, false) {
		t.Error("Put of a 0-TTL answer with min_ttl 0 reported stored")
	}
	if c.Put(zero, makeResp(zero, 300), true, false) {
		t.Error("Put of a block with blocked_ttl 0 reported stored")
	}
	if c.Len() != 1 {
		t.Errorf("Len = %d, want 1", c.Len())
	}
	if e, _ := c.Get(live); e == nil {
		t.Error("the live entry was evicted by a zero-lifetime Put")
	}
}

// TestPut_ReportsStored verifies Put reports a normal store.
func TestPut_ReportsStored(t *testing.T) {
	c := New(100, 3600, 5, 0)
	query := makeQuery("ok.example.com", dns.TypeA)
	if !c.Put(query, makeResp(query, 60), false, false) {
		t.Error("Put reported not stored")
	}
	if !c.Put(query, makeResp(query, 60), true, false) {
		t.Error("Put of a block reported not stored")
	}
}
