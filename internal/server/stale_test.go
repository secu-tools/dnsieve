// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/stats"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// Serve-stale (RFC 8767) through the query pipeline.

// Upstream behaviours of staleClient.
const (
	modeAnswer   = "answer"
	modeNX       = "nxdomain"
	modeBlocked  = "blocked"
	modeError    = "error"
	modeServFail = "servfail"
	modeRefused  = "refused"
	modeFormErr  = "formerr"
)

// staleClient is an upstream whose behaviour a test switches between
// answering and failing. Answers carry a 1-second TTL, so they expire fast.
type staleClient struct {
	mu    sync.Mutex
	mode  string
	addr  string
	delay time.Duration
	calls atomic.Int32
}

func newStaleClient() *staleClient {
	return &staleClient{mode: modeAnswer, addr: "192.0.2.1"}
}

func (s *staleClient) set(mode, addr string, delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode, s.delay = mode, delay
	if addr != "" {
		s.addr = addr
	}
}

func (s *staleClient) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	s.calls.Add(1)
	s.mu.Lock()
	mode, addr, delay := s.mode, s.addr, s.delay
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	resp := dnsmsg.NewReply(msg)
	resp.RecursionAvailable = true
	name := msg.Question[0].Header().Name
	switch mode {
	case modeError:
		return nil, errors.New("upstream unreachable")
	case modeServFail:
		resp.Rcode = dns.RcodeServerFailure
	case modeRefused:
		resp.Rcode = dns.RcodeRefused
	case modeFormErr:
		resp.Rcode = dns.RcodeFormatError
	case modeNX:
		resp.Rcode = dns.RcodeNameError
		resp.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 1},
			SOA: rdata.SOA{Ns: "ns.example.", Mbox: "h.example.", Serial: 1, Minttl: 1},
		}}
	case modeBlocked:
		b := makeBlockedRespWithEDE(msg, "blocked")
		b.Answer[0].Header().TTL = 1
		return b, nil
	default:
		resp.AuthenticatedData = true
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 1},
			A:   rdata.A{Addr: netip.MustParseAddr(addr)},
		}}
	}
	return resp, nil
}

func (s *staleClient) String() string { return "stale-test" }
func (s *staleClient) Close()         {}

// staleConfig is a config with serve-stale on, no min_ttl (so 1-second
// answers expire after a second) and the client response timer off.
func staleConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Cache.MinTTL = 0
	cfg.Cache.BlockedTTL = 1
	cfg.Cache.ServeStale = true
	cfg.Cache.StaleMaxAge = 3600
	cfg.Cache.StaleTTL = 30
	cfg.Cache.StaleRecheck = 30
	cfg.Cache.StaleClientTimeoutMS = 0
	return cfg
}

func staleHandler(t *testing.T, cfg *config.Config, up *staleClient) (*Handler, *cache.Cache) {
	t.Helper()
	c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, 0)
	return buildTestHandler(cfg, c, quietLogger(), []upstream.Client{up}, nil)
}

// staleHandlerNoSignals is staleHandler for an upstream with block detection
// off, so a REFUSED from it is a failure rather than a block.
func staleHandlerNoSignals(t *testing.T, cfg *config.Config, up *staleClient) (*Handler, *cache.Cache) {
	t.Helper()
	c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, 0)
	opts := []upstream.UpstreamOptions{{Signals: dnsmsg.NoBlockSignals()}}
	return buildTestHandler(cfg, c, quietLogger(), []upstream.Client{up}, opts)
}

// waitExpired waits until a 1-second answer cached now has expired.
func waitExpired() { time.Sleep(1100 * time.Millisecond) }

func outcomes(h *Handler) stats.AnswerStats {
	return stats.NewReporter(h.stats, stats.Sources{}).Build("test").Queries.ByAnswer
}

func answerAddr(t *testing.T, m *dns.Msg) string {
	t.Helper()
	if len(m.Answer) != 1 {
		t.Fatalf("got %d answers (rcode %s), want 1", len(m.Answer), dns.RcodeToString[m.Rcode])
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("answer is %T", m.Answer[0])
	}
	return a.A.Addr.String()
}

// primeAndExpire caches an answer for q and waits until it has expired.
func primeAndExpire(t *testing.T, h *Handler, q *dns.Msg) {
	t.Helper()
	if r := h.HandleQuery(context.Background(), q); r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		t.Fatalf("priming query: rcode %s", dns.RcodeToString[r.Rcode])
	}
	waitExpired()
}

// RFC 8767 sections 4 and 5: when no upstream can be reached, the expired
// answer is served with a TTL greater than 0 (30 here) on every record, and
// RFC 8914 code 3.
func TestServeStale_AllUpstreamsFailServesStale(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	h, _ := staleHandler(t, staleConfig(), up)
	q := makeQuery("fail.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeError, "", 0)
	q2 := makeQuery("fail.example.", dns.TypeA)
	q2.ID = 9001
	resp, info := h.handle(context.Background(), q2)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode %s, want NOERROR from the stale entry", dns.RcodeToString[resp.Rcode])
	}
	if got := answerAddr(t, resp); got != "192.0.2.1" {
		t.Errorf("stale answer %s, want the cached 192.0.2.1", got)
	}
	if ttl := resp.Answer[0].Header().TTL; ttl != 30 {
		t.Errorf("stale TTL %d, want stale_ttl 30", ttl)
	}
	if !hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Errorf("EDE codes %v, want 3 (Stale Answer)", edeCodes(resp))
	}
	if resp.ID != 9001 || !resp.RecursionAvailable || resp.AuthenticatedData {
		t.Errorf("header: id=%d ra=%v ad=%v", resp.ID, resp.RecursionAvailable, resp.AuthenticatedData)
	}
	if info.blocked || info.emptyTTL != 30 {
		t.Errorf("reply info %+v, want emptyTTL 30, not blocked", info)
	}
	if got := computeMaxAge(resp, info.emptyTTL); got != 30 {
		t.Errorf("DoH max-age %d, want 30", got)
	}
	if o := outcomes(h); o.Stale != 1 || o.UpstreamFailed != 0 {
		t.Errorf("outcomes %+v, want one stale answer", o)
	}
}

func TestServeStale_OffGivesSERVFAIL(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	cfg := staleConfig()
	cfg.Cache.ServeStale = false
	cfg.Cache.StaleClientTimeoutMS = 1800 // ignored while serve_stale is off
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("off.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeError, "", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("off.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s, want SERVFAIL with serve_stale off", dns.RcodeToString[resp.Rcode])
	}
	if hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Error("stale EDE on a SERVFAIL")
	}
}

// RFC 8767 section 4: a response code other than NOERROR or NXDOMAIN is a
// failure to refresh. Section 6 allows serving stale on SERVFAIL, and leaves
// REFUSED to the implementation; DNSieve treats every such code alike. (By
// default REFUSED is a block signal, and a block is an answer; this upstream
// has block detection off.)
func TestServeStale_ErrorRcodesServeStale(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{modeServFail, modeRefused, modeFormErr} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			up := newStaleClient()
			h, c := staleHandlerNoSignals(t, staleConfig(), up)
			q := makeQuery("rcode-"+mode+".example.", dns.TypeA)
			primeAndExpire(t, h, q)

			up.set(mode, "", 0)
			resp := h.HandleQuery(context.Background(), makeQuery("rcode-"+mode+".example.", dns.TypeA))
			if resp.Rcode != dns.RcodeSuccess || !hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
				t.Fatalf("rcode %s EDE %v, want a stale NOERROR", dns.RcodeToString[resp.Rcode], edeCodes(resp))
			}
			// The error reply must not have replaced the entry (section 4:
			// "leave any previous state intact").
			if c.Stale(q) == nil {
				t.Fatal("the failure replaced or removed the stale entry")
			}
		})
	}
}

// An NXDOMAIN from the upstreams is an answer, not a failure: it is served
// fresh and replaces the stale entry.
func TestServeStale_FreshNXDOMAINIsNotAFailure(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	h, _ := staleHandler(t, staleConfig(), up)
	q := makeQuery("gone.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeNX, "", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("gone.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %s, want the fresh NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	if len(edeCodes(resp)) != 0 {
		t.Errorf("fresh NXDOMAIN carries EDE %v", edeCodes(resp))
	}
}

// RFC 8914 code 19: a stale NXDOMAIN.
func TestServeStale_StaleNXDOMAINUsesCode19(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	up.set(modeNX, "", 0)
	h, _ := staleHandler(t, staleConfig(), up)
	q := makeQuery("nx.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeError, "", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("nx.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %s, want the stale NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	if !hasEDE(resp, dns.ExtendedErrorStaleNXDOMAINAnswer) {
		t.Errorf("EDE codes %v, want 19", edeCodes(resp))
	}
	// negative_min_ttl (600) must not stretch a stale answer's SOA TTL.
	if ttl := resp.Ns[0].Header().TTL; ttl != 30 {
		t.Errorf("stale SOA TTL %d, want stale_ttl 30", ttl)
	}
}

// RFC 8767 section 5: after a failure, the upstreams are not asked again for
// the name until the failure recheck timer runs out; the stale answer is
// served at once.
func TestServeStale_FailureRecheckWindow(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	cfg := staleConfig()
	cfg.Cache.StaleRecheck = 1
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("recheck.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeError, "", 0)
	h.HandleQuery(context.Background(), makeQuery("recheck.example.", dns.TypeA))
	calls := up.calls.Load()

	// The upstream recovers, but within the window it is not asked.
	up.set(modeAnswer, "192.0.2.2", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("recheck.example.", dns.TypeA))
	if up.calls.Load() != calls {
		t.Fatal("upstream asked again inside the failure recheck window")
	}
	if !hasEDE(resp, dns.ExtendedErrorStaleAnswer) || answerAddr(t, resp) != "192.0.2.1" {
		t.Fatalf("want the stale answer inside the window, got EDE %v", edeCodes(resp))
	}
	if o := outcomes(h); o.Stale != 2 {
		t.Errorf("stale answers %d, want 2", o.Stale)
	}

	// After the window the upstream is asked again and the fresh answer wins.
	time.Sleep(1100 * time.Millisecond)
	resp = h.HandleQuery(context.Background(), makeQuery("recheck.example.", dns.TypeA))
	if up.calls.Load() == calls {
		t.Fatal("upstream not asked after the failure recheck window")
	}
	if hasEDE(resp, dns.ExtendedErrorStaleAnswer) || answerAddr(t, resp) != "192.0.2.2" {
		t.Fatalf("want the fresh answer after the window, got EDE %v", edeCodes(resp))
	}
}

// RFC 8767 section 5: the client response timer. A slow upstream gets the
// client a stale answer once the timer runs out; the lookup carries on and
// its answer is cached (section 7).
func TestServeStale_ClientResponseTimer(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	cfg := staleConfig()
	cfg.Cache.StaleClientTimeoutMS = 100
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("slow.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeAnswer, "192.0.2.3", 600*time.Millisecond)
	start := time.Now()
	resp := h.HandleQuery(context.Background(), makeQuery("slow.example.", dns.TypeA))
	took := time.Since(start)
	if !hasEDE(resp, dns.ExtendedErrorStaleAnswer) || answerAddr(t, resp) != "192.0.2.1" {
		t.Fatalf("want the stale answer when the timer runs out, got EDE %v", edeCodes(resp))
	}
	if took > 450*time.Millisecond {
		t.Errorf("stale answer took %v; the 100 ms timer should have answered well before the 600 ms upstream", took)
	}

	// The lookup finishes in the background and its answer is cached. (A
	// query arriving while it is still running joins it, and gets the
	// shared answer, or the stale one if the timer runs out first.)
	waitFor(t, "the late answer", func() bool {
		r := h.HandleQuery(context.Background(), makeQuery("slow.example.", dns.TypeA))
		return len(r.Answer) == 1 && !hasEDE(r, dns.ExtendedErrorStaleAnswer) && answerAddr(t, r) == "192.0.2.3"
	})
	calls := up.calls.Load()
	before := outcomes(h).Cache
	r := h.HandleQuery(context.Background(), makeQuery("slow.example.", dns.TypeA))
	if answerAddr(t, r) != "192.0.2.3" || hasEDE(r, dns.ExtendedErrorStaleAnswer) {
		t.Fatalf("want the cached late answer, got EDE %v", edeCodes(r))
	}
	if up.calls.Load() != calls || outcomes(h).Cache != before+1 {
		t.Error("the late answer was not cached: the query went upstream again")
	}
}

// Without a stale entry the timer does not apply: the client waits for the
// upstream.
func TestServeStale_ClientTimerNeedsStaleEntry(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	cfg := staleConfig()
	cfg.Cache.StaleClientTimeoutMS = 50
	up.set(modeAnswer, "192.0.2.4", 200*time.Millisecond)
	h, _ := staleHandler(t, cfg, up)
	resp := h.HandleQuery(context.Background(), makeQuery("new.example.", dns.TypeA))
	if hasEDE(resp, dns.ExtendedErrorStaleAnswer) || answerAddr(t, resp) != "192.0.2.4" {
		t.Fatalf("want the upstream answer, got EDE %v", edeCodes(resp))
	}
}

// A fast upstream answers within the timer: no stale answer.
func TestServeStale_FastUpstreamBeatsTimer(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	cfg := staleConfig()
	cfg.Cache.StaleClientTimeoutMS = 1000
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("fast.example.", dns.TypeA)
	primeAndExpire(t, h, q)
	up.set(modeAnswer, "192.0.2.5", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("fast.example.", dns.TypeA))
	if hasEDE(resp, dns.ExtendedErrorStaleAnswer) || answerAddr(t, resp) != "192.0.2.5" {
		t.Fatalf("want the fresh answer, got EDE %v", edeCodes(resp))
	}
}

// RFC 8767 section 5: with RD clear, expired records are not consulted.
func TestServeStale_NoRDNoStale(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	h, _ := staleHandler(t, staleConfig(), up)
	q := makeQuery("nord.example.", dns.TypeA)
	primeAndExpire(t, h, q)

	up.set(modeError, "", 0)
	q2 := makeQuery("nord.example.", dns.TypeA)
	q2.RecursionDesired = false
	resp := h.HandleQuery(context.Background(), q2)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s, want SERVFAIL for RD=0", dns.RcodeToString[resp.Rcode])
	}
}

// RFC 8767 section 5: past the maximum stale timer, no stale answer.
func TestServeStale_PastMaxAgeSERVFAIL(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	cfg := staleConfig()
	cfg.Cache.StaleMaxAge = 1
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("old.example.", dns.TypeA)
	primeAndExpire(t, h, q) // expired about 0.1 s ago
	time.Sleep(1100 * time.Millisecond)

	up.set(modeError, "", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("old.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s, want SERVFAIL past stale_max_age", dns.RcodeToString[resp.Rcode])
	}
}

// RFC 8767 section 7: an answer with a 0-second TTL is never a stale
// fallback, even when min_ttl kept it cached.
func TestServeStale_ZeroTTLAnswerNeverStale(t *testing.T) {
	t.Parallel()
	up := &zeroTTLClient{}
	cfg := staleConfig()
	cfg.Cache.MinTTL = 1
	c := cache.New(100, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, 0)
	h, _ := buildTestHandler(cfg, c, quietLogger(), []upstream.Client{up}, nil)
	h.HandleQuery(context.Background(), makeQuery("zero.example.", dns.TypeA))
	waitExpired()
	up.fail.Store(true)
	resp := h.HandleQuery(context.Background(), makeQuery("zero.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s, want SERVFAIL: a 0-TTL answer must not be served stale", dns.RcodeToString[resp.Rcode])
	}
}

// zeroTTLClient answers with a 0-second TTL until fail is set.
type zeroTTLClient struct{ fail atomic.Bool }

func (z *zeroTTLClient) Query(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if z.fail.Load() {
		return nil, errors.New("down")
	}
	resp := dnsmsg.NewReply(msg)
	resp.Answer = []dns.RR{&dns.A{
		Hdr: dns.Header{Name: msg.Question[0].Header().Name, Class: dns.ClassINET, TTL: 0},
		A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.9")},
	}}
	return resp, nil
}
func (z *zeroTTLClient) String() string { return "zero-ttl" }
func (z *zeroTTLClient) Close()         {}

// A blocked reply that has expired is served stale as a blocked reply: a
// blocked name stays blocked while the upstreams are down.
func TestServeStale_BlockedEntryStaysBlocked(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	up.set(modeBlocked, "", 0)
	cfg := staleConfig()
	cfg.Cache.ClientBlockedTTL = 86400
	h, _ := staleHandler(t, cfg, up)
	q := makeQuery("ads.example.", dns.TypeA)
	h.HandleQuery(context.Background(), q)
	waitExpired()

	up.set(modeError, "", 0)
	resp, info := h.handle(context.Background(), makeQuery("ads.example.", dns.TypeA))
	if a, ok := resp.Answer[0].(*dns.A); !ok || !a.A.Addr.IsUnspecified() {
		t.Fatalf("stale reply is not the blocked reply: %v", resp)
	}
	if !hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Errorf("EDE codes %v, want 3 alongside the block", edeCodes(resp))
	}
	if ttl := resp.Answer[0].Header().TTL; ttl != 30 {
		t.Errorf("stale blocked TTL %d, want stale_ttl 30, not client_blocked_ttl", ttl)
	}
	if !info.blocked {
		t.Error("reply info must mark a stale blocked reply as blocked")
	}
	o := outcomes(h)
	if o.BlockedStale != 1 {
		t.Errorf("blocked stale answers %d, want 1", o.BlockedStale)
	}
	if rep := stats.NewReporter(h.stats, stats.Sources{}).Build("test"); rep.Queries.Blocked != 2 {
		t.Errorf("blocked queries %d, want 2 (the upstream block and the stale one)", rep.Queries.Blocked)
	}
}

// The whitelist path falls back the same way, and only to an entry the
// whitelist resolver stored.
func TestServeStale_WhitelistResolverFails(t *testing.T) {
	t.Parallel()
	cfg := staleConfig()
	cfg.Whitelist = config.WhitelistConfig{Enabled: true}
	wlClient := newStaleClient()
	wl := upstream.NewWhitelistResolverFromClient(wlClient, &cfg.Whitelist, testDomainList(t, []string{"*.allowed.example"}))
	up := newStaleClient()
	resolver := upstream.NewResolverFromClients([]upstream.Client{up}, 2*time.Second, quietLogger())
	c := cache.New(100, 3600, 0, 0)
	h := NewHandler(resolver, wl, nil, c, quietLogger(), cfg)

	q := makeQuery("www.allowed.example.", dns.TypeA)
	h.HandleQuery(context.Background(), q)
	waitExpired()

	wlClient.set(modeError, "", 0)
	resp := h.HandleQuery(context.Background(), makeQuery("www.allowed.example.", dns.TypeA))
	if resp.Rcode != dns.RcodeSuccess || !hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Fatalf("rcode %s EDE %v, want a stale answer from the whitelist entry", dns.RcodeToString[resp.Rcode], edeCodes(resp))
	}
	if up.calls.Load() != 0 {
		t.Fatal("blocking upstream asked for a whitelisted name")
	}
	if o := outcomes(h); o.Stale != 1 {
		t.Errorf("stale answers %d, want 1", o.Stale)
	}
}

// A background refresh that fails starts the failure recheck window, so the
// first query after expiry gets the stale answer without waiting.
func TestServeStale_FailedRefreshStartsRecheck(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	h, c := staleHandler(t, staleConfig(), up)
	q := makeQuery("refresh.example.", dns.TypeA)
	h.HandleQuery(context.Background(), q)

	up.set(modeError, "", 0)
	refresh := h.refreshFunc(2 * time.Second)
	refresh(makeQuery("refresh.example.", dns.TypeA))
	waitExpired()
	calls := up.calls.Load()
	resp := h.HandleQuery(context.Background(), makeQuery("refresh.example.", dns.TypeA))
	if up.calls.Load() != calls {
		t.Fatal("upstream asked inside the recheck window started by the failed refresh")
	}
	if !hasEDE(resp, dns.ExtendedErrorStaleAnswer) {
		t.Fatalf("EDE %v, want a stale answer", edeCodes(resp))
	}
	if c.Stale(q) == nil {
		t.Fatal("failed refresh removed the entry")
	}
}

// The text report shows stale answers.
func TestServeStale_CountedInReport(t *testing.T) {
	t.Parallel()
	up := newStaleClient()
	h, _ := staleHandler(t, staleConfig(), up)
	q := makeQuery("report.example.", dns.TypeA)
	primeAndExpire(t, h, q)
	up.set(modeError, "", 0)
	h.HandleQuery(context.Background(), makeQuery("report.example.", dns.TypeA))

	rep := stats.NewReporter(h.stats, stats.Sources{}).Build("test")
	if rep.Cache.Misses != 2 {
		t.Errorf("misses %d, want 2 (the first lookup and the stale answer)", rep.Cache.Misses)
	}
	text := strings.Join(stats.Lines(rep), "\n")
	if !strings.Contains(text, "stale 1") {
		t.Errorf("report does not show the stale answer:\n%s", text)
	}
}
