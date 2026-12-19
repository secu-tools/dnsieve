// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package cache

import (
	"container/heap"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// Tests for serve-stale (RFC 8767) and the RFC 8767 section 4 TTL cap.

// expireAgo makes q's entry expired d ago, keeping the heap ordered.
func expireAgo(c *Cache, q *dns.Msg, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[c.key(q)]
	e.ExpiresAt = time.Now().Add(-d)
	e.slot.expiresAt = e.ExpiresAt
	heap.Fix(&c.expiry, e.slot.index)
}

func staleCache(maxAge time.Duration) *Cache {
	c := New(100, 3600, 0, 0)
	c.SetServeStale(maxAge)
	return c
}

func TestServeStaleOff_ExpiredEntryRemoved(t *testing.T) {
	c := New(100, 3600, 0, 0)
	q := makeQuery("off.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	expire(c, q)

	if c.Stale(q) != nil {
		t.Fatal("Stale returned an entry with serve-stale off")
	}
	if e, _ := c.Get(q); e != nil {
		t.Fatal("Get served an expired entry")
	}
	if cached(c, q) {
		t.Fatal("expired entry kept with serve-stale off")
	}
}

func TestServeStale_ExpiredEntryKeptAndReturned(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("kept.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	expireAgo(c, q, 10*time.Minute)

	if e, _ := c.Get(q); e != nil {
		t.Fatal("Get must not serve an expired entry as fresh")
	}
	if !cached(c, q) {
		t.Fatal("expired entry within stale_max_age was removed")
	}
	e := c.Stale(q)
	if e == nil {
		t.Fatal("Stale returned nil for an entry 10 minutes past expiry with a 1 hour window")
	}
	if got := e.StaleFor(); got < 10*time.Minute || got > 11*time.Minute {
		t.Errorf("StaleFor = %v, want about 10m", got)
	}
	checkQueue(t, c)
}

func TestServeStale_FreshEntryIsNotStale(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("fresh.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	if c.Stale(q) != nil {
		t.Fatal("Stale returned an entry that has not expired")
	}
	if c.Stale(makeQuery("missing.example.", dns.TypeA)) != nil {
		t.Fatal("Stale returned an entry for a name never cached")
	}
}

// RFC 8767 section 5: the maximum stale timer bounds how long after expiry
// an entry is retained.
func TestServeStale_PastMaxAgeRemoved(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("old.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	expireAgo(c, q, time.Hour+time.Minute)

	if c.Stale(q) != nil {
		t.Fatal("Stale returned an entry past stale_max_age")
	}
	if e, _ := c.Get(q); e != nil {
		t.Fatal("Get served an entry past stale_max_age")
	}
	if cached(c, q) {
		t.Fatal("entry past stale_max_age not removed on lookup")
	}
	if s := c.Stats(); s.Expired != 1 {
		t.Errorf("Expired = %d, want 1", s.Expired)
	}
}

// RFC 8767 section 7: data with a 0-second TTL is unusable "even for stale
// fallback". min_ttl still caches it as a fresh answer.
func TestServeStale_ZeroTTLNeverStale(t *testing.T) {
	c := New(100, 3600, 60, 0)
	c.SetServeStale(time.Hour)
	q := makeQuery("zero.example.", dns.TypeA)
	if !c.Put(q, makeResp(q, 0), false, false) {
		t.Fatal("0-TTL answer not cached for min_ttl")
	}
	if e, _ := c.Get(q); e == nil {
		t.Fatal("0-TTL answer not served fresh within min_ttl")
	}
	expire(c, q)
	if c.Stale(q) != nil {
		t.Fatal("an answer with a 0-second TTL record was offered as stale")
	}
	if e, _ := c.Get(q); e != nil || cached(c, q) {
		t.Fatal("expired 0-TTL answer must be removed, not kept for stale use")
	}
}

func TestServeStale_ZeroTTLInAuthorityNeverStale(t *testing.T) {
	c := New(100, 3600, 60, 0)
	c.SetServeStale(time.Hour)
	q := makeQuery("nx0.example.", dns.TypeA)
	resp := dnsmsg.NewReply(q)
	resp.Rcode = dns.RcodeNameError
	resp.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 0},
		SOA: rdata.SOA{Ns: "ns.example.", Mbox: "h.example.", Minttl: 300},
	}}
	c.Put(q, resp, false, false)
	expire(c, q)
	if c.Stale(q) != nil {
		t.Fatal("NXDOMAIN with a 0-TTL SOA offered as stale")
	}
}

func TestServeStale_DisabledAgainHasNoEffectOnFresh(t *testing.T) {
	c := staleCache(time.Hour)
	c.SetServeStale(-time.Second) // negative means off
	q := makeQuery("neg.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	expire(c, q)
	if c.Stale(q) != nil {
		t.Fatal("negative stale_max_age must disable serve-stale")
	}
}

func TestMarkFailed_FailedWithin(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("fail.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	e, _ := c.Get(q)
	if e.FailedWithin(30 * time.Second) {
		t.Fatal("new entry reports a failure")
	}
	c.MarkFailed(q)
	if !e.FailedWithin(30 * time.Second) {
		t.Fatal("failure not recorded")
	}
	if e.FailedWithin(0) {
		t.Fatal("a 0 window must never match")
	}
	// Pretend the failure was 31 seconds ago: outside a 30 second window.
	e.failedAt.Store(time.Now().Add(-31 * time.Second).UnixNano())
	if e.FailedWithin(30 * time.Second) {
		t.Fatal("failure older than the window still matches")
	}

	// A successful Put replaces the entry, clearing the failure.
	c.MarkFailed(q)
	c.Put(q, makeResp(q, 300), false, false)
	e2, _ := c.Get(q)
	if e2.FailedWithin(time.Minute) {
		t.Fatal("a fresh answer must clear the failure recheck window")
	}

	// Marking a name never cached is a no-op.
	c.MarkFailed(makeQuery("never.example.", dns.TypeA))
	c.MarkFailed(new(dns.Msg))
}

// RFC 8767 section 6: stale records go before live ones when the cache is
// full.
func TestServeStale_EvictedBeforeLiveEntries(t *testing.T) {
	c := New(3, 3600, 0, 0)
	c.SetServeStale(time.Hour)
	qs := names("ev", 4)
	for _, q := range qs[:3] {
		c.Put(q, makeResp(q, 300), false, false)
	}
	// Serve the middle one so the eviction policy alone would keep it.
	c.Get(qs[1])
	expireAgo(c, qs[1], time.Minute)

	c.Put(qs[3], makeResp(qs[3], 300), false, false)
	if cached(c, qs[1]) {
		t.Fatal("stale entry kept while a live one was evicted")
	}
	for _, q := range []*dns.Msg{qs[0], qs[2], qs[3]} {
		if !cached(c, q) {
			t.Fatalf("live entry %s evicted", q.Question[0].Header().Name)
		}
	}
	checkQueue(t, c)
}

// RFC 8767 section 4: cache lifetimes are capped at 7 days, and a TTL with
// the high-order bit set is a large positive value, capped the same way.
func TestComputeTTL_CappedAtSevenDays(t *testing.T) {
	c := New(100, 3600, 60, 0)
	q := makeQuery("cap.example.", dns.TypeA)
	for _, ttl := range []uint32{30 * 86400, 1 << 31, 1<<32 - 1} {
		if got := c.computeTTL(makeResp(q, ttl), false); got != MaxCacheTTL {
			t.Errorf("TTL %d: lifetime %v, want %v", ttl, got, MaxCacheTTL)
		}
	}
	if got := c.computeTTL(makeResp(q, 604800), false); got != MaxCacheTTL {
		t.Errorf("TTL 604800: lifetime %v, want %v", got, MaxCacheTTL)
	}
	if got := c.computeTTL(makeResp(q, 86400), false); got != 86400*time.Second {
		t.Errorf("TTL 86400: lifetime %v, want unchanged", got)
	}
	// Blocked replies use blocked_ttl, a local setting, not the cap.
	cb := New(100, 30*86400, 60, 0)
	if got := cb.computeTTL(makeResp(q, 300), true); got != 30*86400*time.Second {
		t.Errorf("blocked lifetime %v, want blocked_ttl", got)
	}
	if MaxCacheTTL != 604800*time.Second {
		t.Fatalf("MaxCacheTTL = %v, want RFC 8767's 604800 seconds", MaxCacheTTL)
	}
}

func TestPut_HugeTTLExpiresWithinSevenDays(t *testing.T) {
	c := New(100, 3600, 0, 0)
	q := makeQuery("huge.example.", dns.TypeA)
	c.Put(q, makeResp(q, 1<<32-1), false, false)
	e, _ := c.Get(q)
	if left := time.Until(e.ExpiresAt); left > MaxCacheTTL || left < MaxCacheTTL-time.Minute {
		t.Fatalf("entry expires in %v, want about 7 days", left)
	}
}

func multiRecordResp(q *dns.Msg) *dns.Msg {
	resp := makeResp(q, 300)
	resp.AuthenticatedData = true
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 900},
		A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.7")},
	})
	resp.Ns = []dns.RR{&dns.NS{
		Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 86400},
		NS:  rdata.NS{Ns: "ns.example."},
	}}
	resp.Extra = []dns.RR{&dns.A{
		Hdr: dns.Header{Name: "ns.example.", Class: dns.ClassINET, TTL: 86400},
		A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.53")},
	}}
	return resp
}

// RFC 8767 section 4: every expired record in a stale reply MUST get a TTL
// greater than 0 (RECOMMENDED 30). RFC 8914: EDE code 3 marks the answer.
func TestMakeStaleResponse_TTLsAndEDE(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("multi.example.", dns.TypeA)
	c.Put(q, multiRecordResp(q), false, false)
	expire(c, q)
	e := c.Stale(q)
	if e == nil {
		t.Fatal("no stale entry")
	}

	client := makeQuery("MULTI.example.", dns.TypeA)
	client.ID = 4242
	resp := MakeStaleResponse(client, e, 30)
	if resp == nil {
		t.Fatal("MakeStaleResponse returned nil")
	}
	if resp.ID != 4242 || resp.Question[0].Header().Name != "MULTI.example." {
		t.Errorf("reply header not matched to the client query: id=%d q=%s", resp.ID, resp.Question[0].Header().Name)
	}
	n := 0
	for _, section := range [][]dns.RR{resp.Answer, resp.Ns, resp.Extra} {
		for _, rr := range section {
			n++
			if rr.Header().TTL != 30 {
				t.Errorf("%s TTL %d, want 30", rr.Header().Name, rr.Header().TTL)
			}
		}
	}
	if n != 4 {
		t.Fatalf("got %d records, want 4", n)
	}
	if resp.AuthenticatedData {
		t.Error("AD must be cleared on a stale reply")
	}
	ede := testutil.EDECodes(resp)
	if dns.ExtendedErrorStaleAnswer != 3 {
		t.Fatalf("library Stale Answer code is %d, RFC 8914 says 3", dns.ExtendedErrorStaleAnswer)
	}
	if len(ede) != 1 || ede[0] != 3 {
		t.Fatalf("EDE = %+v, want one with code 3 (Stale Answer)", ede)
	}
	if resp.UDPSize == 0 {
		t.Error("UDPSize must be set so the OPT record carrying EDE is packed")
	}
	if resp.Data != nil {
		t.Error("Data must be cleared")
	}
	// The stored entry is untouched.
	if again := MakeStaleResponse(client, e, 30); len(testutil.EDECodes(again)) != 1 {
		t.Error("a second stale reply must carry exactly one EDE: the entry was modified")
	}
	if err := resp.Pack(); err != nil {
		t.Fatalf("stale reply does not pack: %v", err)
	}
}

// RFC 8767 section 4: the TTL MUST be greater than 0.
func TestMakeStaleResponse_ZeroTTLRaisedToOne(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("one.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	expire(c, q)
	resp := MakeStaleResponse(q, c.Stale(q), 0)
	if got := resp.Answer[0].Header().TTL; got != 1 {
		t.Fatalf("TTL %d, want 1", got)
	}
}

// RFC 8914: a stale NXDOMAIN carries code 19 (Stale NXDOMAIN Answer).
func TestMakeStaleResponse_NXDOMAINUsesCode19(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("gone.example.", dns.TypeA)
	resp := dnsmsg.NewReply(q)
	resp.Rcode = dns.RcodeNameError
	resp.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 900},
		SOA: rdata.SOA{Ns: "ns.example.", Mbox: "h.example.", Minttl: 300},
	}}
	c.Put(q, resp, false, false)
	expire(c, q)
	out := MakeStaleResponse(q, c.Stale(q), 30)
	if out.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %s, want NXDOMAIN", dns.RcodeToString[out.Rcode])
	}
	ede := testutil.EDECodes(out)
	if dns.ExtendedErrorStaleNXDOMAINAnswer != 19 {
		t.Fatalf("library Stale NXDOMAIN Answer code is %d, RFC 8914 says 19", dns.ExtendedErrorStaleNXDOMAINAnswer)
	}
	if len(ede) != 1 || ede[0] != 19 {
		t.Fatalf("EDE = %+v, want code 19", ede)
	}
	if out.Ns[0].Header().TTL != 30 {
		t.Errorf("SOA TTL %d, want 30", out.Ns[0].Header().TTL)
	}
}

func TestMakeStaleResponse_BadDataReturnsNil(t *testing.T) {
	q := makeQuery("bad.example.", dns.TypeA)
	if MakeStaleResponse(q, &Entry{Data: []byte{1, 2, 3}}, 30) != nil {
		t.Fatal("unpackable data must return nil")
	}
}

func TestServeStale_ConcurrentStaleAndPut(t *testing.T) {
	c := staleCache(time.Hour)
	q := makeQuery("race.example.", dns.TypeA)
	c.Put(q, makeResp(q, 300), false, false)
	expire(c, q)
	// The writer only uses Put: entries are never changed once stored, so
	// Stale, MarkFailed and MakeStaleResponse may read one while Put
	// replaces it.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 200 {
			c.Put(q, makeResp(q, uint32(300+i)), false, false)
		}
	}()
	for range 200 {
		if e := c.Stale(q); e != nil {
			e.FailedWithin(time.Second)
			c.MarkFailed(q)
			_ = MakeStaleResponse(q, e, 30)
		}
		c.Get(q)
	}
	<-done
	checkQueue(t, c)
}
