// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/server"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// -- RFC 8767: Serving Stale Data to Improve DNS Resiliency --
//
// Unlike the rest of this suite, these tests need no network: DNSieve runs
// in-process, started by server.RunContext as the real binary is, in front
// of a local UDP upstream that each test switches between answering, failing
// and staying silent. Every query goes over the wire. RFC 8914 Extended DNS
// Error codes 3 and 19 mark the stale answers.

// Behaviours of the fake upstream.
const (
	upAnswer   int32 = iota // A record, TTL upTTL
	upNX                    // NXDOMAIN with an SOA, TTL upTTL
	upSilent                // never replies: DNSieve times out
	upServFail              // SERVFAIL
	upSlow                  // answers after upDelay
)

// fakeUpstream is a local UDP DNS server whose behaviour a test controls.
type fakeUpstream struct {
	addr  string
	mode  atomic.Int32
	ttl   atomic.Uint32
	ip    atomic.Value // string
	delay time.Duration
	calls atomic.Int32
}

func startFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on UDP: %v", err)
	}
	u := &fakeUpstream{addr: pc.LocalAddr().String(), delay: 800 * time.Millisecond}
	u.ttl.Store(1)
	u.ip.Store("192.0.2.1")
	t.Cleanup(func() { pc.Close() })
	go func() {
		var wmu sync.Mutex
		for {
			buf := make([]byte, 4096)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			dnsmsg.SetWire(q, buf[:n])
			if q.Unpack() != nil || len(q.Question) == 0 {
				continue
			}
			go func() {
				resp := u.reply(q)
				if resp == nil || resp.Pack() != nil {
					return
				}
				wmu.Lock()
				defer wmu.Unlock()
				_, _ = pc.WriteTo(dnsmsg.Wire(resp), from)
			}()
		}
	}()
	return u
}

func (u *fakeUpstream) reply(q *dns.Msg) *dns.Msg {
	u.calls.Add(1)
	mode := u.mode.Load()
	switch mode {
	case upSilent:
		return nil
	case upSlow:
		time.Sleep(u.delay)
	}
	resp := dnsmsg.NewReply(q)
	resp.RecursionAvailable = true
	ttl := u.ttl.Load()
	switch mode {
	case upServFail:
		resp.Rcode = dns.RcodeServerFailure
	case upNX:
		resp.Rcode = dns.RcodeNameError
		resp.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: ttl},
			SOA: rdata.SOA{Ns: "ns.example.", Mbox: "h.example.", Serial: 1, Minttl: ttl},
		}}
	default:
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: ttl},
			A:   rdata.A{Addr: netip.MustParseAddr(u.ip.Load().(string))},
		}}
	}
	return resp
}

// startStaleProxy starts DNSieve on a free loopback port in front of up,
// with serve-stale on at the RFC 8767 values, min_ttl 0 (so 1-second answers
// expire after a second) and a short upstream timeout. edit adjusts the
// config before start. It returns the proxy's address.
func startStaleProxy(t *testing.T, up *fakeUpstream, edit func(*config.Config)) string {
	t.Helper()
	port := testutil.FreePort(t)
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{{Address: up.addr, Protocol: "udp"}}
	cfg.UpstreamSettings.TimeoutMS = 500
	cfg.Downstream.Plain.Enabled = true
	cfg.Downstream.Plain.ListenAddresses = []string{"127.0.0.1"}
	cfg.Downstream.Plain.Port = port
	cfg.Downstream.DoT.Enabled = false
	cfg.Downstream.DoH.Enabled = false
	cfg.Whitelist.Enabled = false
	cfg.Cache.Enabled = true
	cfg.Cache.MinTTL = 0
	cfg.Cache.ServeStale = true
	cfg.Cache.StaleMaxAge = 86400
	cfg.Cache.StaleTTL = 30
	cfg.Cache.StaleRecheck = 30
	cfg.Cache.StaleClientTimeoutMS = 0
	if edit != nil {
		edit(cfg)
	}
	if _, errs := cfg.Validate(); len(errs) > 0 {
		t.Fatalf("config invalid: %v", errs)
	}
	lc := logging.DefaultConfig()
	lc.StdoutMode = "off"
	logger := logging.NewStdoutOnly(lc, "rfc8767")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.RunContext(ctx, cfg, logger); err != nil {
			t.Logf("server stopped: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if !testutil.WaitForPort("tcp", addr, 5*time.Second) {
		t.Fatalf("proxy did not start on %s", addr)
	}
	return addr
}

// ask sends a query for name over UDP. edns adds an OPT record (so EDE can
// be returned); rd sets the Recursion Desired flag.
func ask(t *testing.T, addr, name string, edns, rd bool) *dns.Msg {
	t.Helper()
	q := makeQuery(name, dns.TypeA)
	q.RecursionDesired = rd
	if edns {
		q.UDPSize = 1232
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, _, err := new(dns.Client).Exchange(ctx, q, "udp", addr)
	if err != nil {
		t.Fatalf("query %s: %v", name, err)
	}
	return resp
}

// prime caches an answer for name and waits for it to expire.
func prime(t *testing.T, addr, name string) {
	t.Helper()
	if r := ask(t, addr, name, true, true); r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		t.Fatalf("priming %s: rcode %s", name, dns.RcodeToString[r.Rcode])
	}
	time.Sleep(1100 * time.Millisecond)
}

// TestRFC8767_S4_StaleTTLGreaterThanZero: section 4, "When returning a
// response containing stale records, a recursive resolver MUST set the TTL
// of each expired record in the message to a value greater than 0, with a
// RECOMMENDED value of 30 seconds." Section 5: stale data is used when no
// upstream can be reached. RFC 8914 code 3 marks the answer.
func TestRFC8767_S4_StaleTTLGreaterThanZero(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, nil)
	prime(t, addr, "ttl.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "ttl.example.", true, true)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("rcode %s, %d answers: want the stale answer", dns.RcodeToString[resp.Rcode], len(resp.Answer))
	}
	for _, rr := range append(append([]dns.RR{}, resp.Answer...), resp.Ns...) {
		if ttl := rr.Header().TTL; ttl == 0 || ttl != 30 {
			t.Errorf("%s TTL %d: MUST be > 0, configured 30", rr.Header().Name, ttl)
		}
	}
	if !testutil.HasEDE(resp, 3) {
		t.Errorf("EDE %v, want 3 (Stale Answer, RFC 8914 section 4.4)", testutil.EDECodes(resp))
	}
	if resp.AuthenticatedData {
		t.Error("AD set on a stale answer")
	}
}

// TestRFC8767_S4_FailureLeavesStateIntact: section 4, answers with a
// response code other than NOERROR or NXDOMAIN "SHOULD be considered a
// failure to refresh the data and therefore leave any previous state
// intact"; section 6 allows a stale answer on SERVFAIL.
func TestRFC8767_S4_FailureLeavesStateIntact(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, func(c *config.Config) { c.Cache.StaleRecheck = 1 })
	prime(t, addr, "intact.example.")

	up.mode.Store(upServFail)
	resp := ask(t, addr, "intact.example.", true, true)
	if resp.Rcode != dns.RcodeSuccess || !testutil.HasEDE(resp, 3) {
		t.Fatalf("rcode %s EDE %v: want the stale answer after SERVFAIL", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}

	// Once the upstream answers again (after the recheck window), the fresh
	// answer replaces the stale one.
	time.Sleep(1100 * time.Millisecond)
	up.ip.Store("192.0.2.2")
	up.mode.Store(upAnswer)
	resp = ask(t, addr, "intact.example.", true, true)
	if testutil.HasEDE(resp, 3) || len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.Addr.String() != "192.0.2.2" {
		t.Fatalf("want the fresh answer once the upstream recovers, got EDE %v answer %v", testutil.EDECodes(resp), resp.Answer)
	}
}

// TestRFC8767_S4_NXDOMAINIsARefresh: section 4, NOERROR and NXDOMAIN answers
// "MUST be considered to have refreshed the data". An NXDOMAIN is served
// fresh, never replaced by the stale positive answer.
func TestRFC8767_S4_NXDOMAINIsARefresh(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, nil)
	prime(t, addr, "removed.example.")

	up.mode.Store(upNX)
	resp := ask(t, addr, "removed.example.", true, true)
	if resp.Rcode != dns.RcodeNameError || len(testutil.EDECodes(resp)) != 0 {
		t.Fatalf("rcode %s EDE %v: want the fresh NXDOMAIN", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}
}

// TestRFC8767_S4_TTLCap: section 4, TTLs "SHOULD be capped on the order of
// days to weeks, with a recommended cap of 604,800 seconds (7 days)", and a
// value with the high-order bit set is positive, not 0.
func TestRFC8767_S4_TTLCap(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	up.ttl.Store(1<<32 - 1)
	addr := startStaleProxy(t, up, nil)
	ask(t, addr, "huge.example.", true, true)
	resp := ask(t, addr, "huge.example.", true, true) // from the cache
	if len(resp.Answer) != 1 {
		t.Fatalf("%d answers", len(resp.Answer))
	}
	if ttl := resp.Answer[0].Header().TTL; ttl == 0 || ttl > 604800 {
		t.Fatalf("cached TTL %d, want between 1 and 604800", ttl)
	}
	if n := up.calls.Load(); n != 1 {
		t.Fatalf("upstream asked %d times: a high-bit TTL must be cached, not treated as 0", n)
	}
}

// TestRFC8767_S5_ClientResponseTimer: section 5, "If the answer has not been
// completely determined by the time the client response timer has elapsed,
// the resolver should then check its cache to see whether there is expired
// data", answer with it, and continue refreshing (section 7).
func TestRFC8767_S5_ClientResponseTimer(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, func(c *config.Config) {
		c.UpstreamSettings.TimeoutMS = 2000
		c.Cache.StaleClientTimeoutMS = 200
	})
	prime(t, addr, "slow.example.")

	up.ip.Store("192.0.2.3")
	up.mode.Store(upSlow) // 800 ms
	start := time.Now()
	resp := ask(t, addr, "slow.example.", true, true)
	if took := time.Since(start); took > 650*time.Millisecond {
		t.Errorf("answer took %v: the 200 ms timer should answer before the 800 ms upstream", took)
	}
	if !testutil.HasEDE(resp, 3) || resp.Answer[0].(*dns.A).A.Addr.String() != "192.0.2.1" {
		t.Fatalf("want the stale answer when the timer runs out, got EDE %v", testutil.EDECodes(resp))
	}

	// The lookup carried on; its answer is now cached.
	time.Sleep(900 * time.Millisecond)
	calls := up.calls.Load()
	resp = ask(t, addr, "slow.example.", true, true)
	if testutil.HasEDE(resp, 3) || resp.Answer[0].(*dns.A).A.Addr.String() != "192.0.2.3" {
		t.Fatalf("want the late fresh answer from the cache, got EDE %v answer %v", testutil.EDECodes(resp), resp.Answer)
	}
	if up.calls.Load() != calls {
		t.Error("the late answer was not cached: the upstream was asked again")
	}
}

// TestRFC8767_S5_FailureRecheckTimer: section 5, "Attempts to refresh from
// non-responsive or otherwise failing authoritative nameservers are
// recommended to be done no more frequently than every 30 seconds"; within
// that period "the cache may be immediately consulted for stale data".
func TestRFC8767_S5_FailureRecheckTimer(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, nil) // stale_recheck = 30
	prime(t, addr, "recheck.example.")

	up.mode.Store(upSilent)
	ask(t, addr, "recheck.example.", true, true) // fails after the 500 ms timeout
	calls := up.calls.Load()
	start := time.Now()
	for range 3 {
		resp := ask(t, addr, "recheck.example.", true, true)
		if !testutil.HasEDE(resp, 3) {
			t.Fatalf("EDE %v, want the stale answer inside the recheck window", testutil.EDECodes(resp))
		}
	}
	if up.calls.Load() != calls {
		t.Errorf("upstream asked %d more times inside the 30 s recheck window", up.calls.Load()-calls)
	}
	if took := time.Since(start); took > 400*time.Millisecond {
		t.Errorf("3 stale answers took %v: inside the window they must not wait for the upstream", took)
	}
}

// TestRFC8767_S5_MaximumStaleTimer: section 5, the maximum stale timer "defines
// the length of time after a record expires that it should be retained in
// the cache". Past it, no stale answer.
func TestRFC8767_S5_MaximumStaleTimer(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, func(c *config.Config) { c.Cache.StaleMaxAge = 1 })
	prime(t, addr, "maxstale.example.")
	time.Sleep(1100 * time.Millisecond)

	up.mode.Store(upSilent)
	resp := ask(t, addr, "maxstale.example.", true, true)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s, want SERVFAIL past the maximum stale timer", dns.RcodeToString[resp.Rcode])
	}
}

// TestRFC8767_S5_NoRecursionDesired: section 5, "If it finds no relevant
// unexpired data and the Recursion Desired flag is not set in the request,
// it should immediately return the response without consulting the cache for
// expired records."
func TestRFC8767_S5_NoRecursionDesired(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, nil)
	prime(t, addr, "nord.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "nord.example.", true, false)
	if testutil.HasEDE(resp, 3) || len(resp.Answer) != 0 {
		t.Fatalf("RD=0 query got expired data: rcode %s EDE %v", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}
}

// TestRFC8767_S7_ZeroTTLNotStale: section 7, "The continuing prohibition
// against using data with a 0-second TTL beyond the current transaction
// explicitly extends to it being unusable even for stale fallback".
func TestRFC8767_S7_ZeroTTLNotStale(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	up.ttl.Store(0)
	addr := startStaleProxy(t, up, func(c *config.Config) { c.Cache.MinTTL = 1 })
	prime(t, addr, "zero.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "zero.example.", true, true)
	if resp.Rcode != dns.RcodeServerFailure || testutil.HasEDE(resp, 3) {
		t.Fatalf("rcode %s EDE %v: a 0-TTL answer must not be served stale", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}
}

// TestRFC8914_StaleNXDOMAINCode19: RFC 8914 section 4.20, code 19 (Stale
// NXDOMAIN Answer) for a previously cached NXDOMAIN served stale.
func TestRFC8914_StaleNXDOMAINCode19(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	up.mode.Store(upNX)
	addr := startStaleProxy(t, up, nil)
	prime(t, addr, "nx.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "nx.example.", true, true)
	if resp.Rcode != dns.RcodeNameError || !testutil.HasEDE(resp, 19) {
		t.Fatalf("rcode %s EDE %v: want a stale NXDOMAIN with code 19", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}
	for _, rr := range resp.Ns {
		if rr.Header().TTL != 30 {
			t.Errorf("stale SOA TTL %d, want 30", rr.Header().TTL)
		}
	}
}

// A client that sent no OPT record gets the stale answer without one (RFC
// 6891), so without the EDE, but still with the stale TTL.
func TestRFC8767_NonEDNSClient(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, nil)
	prime(t, addr, "plain.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "plain.example.", false, true)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].Header().TTL != 30 {
		t.Fatalf("rcode %s answers %v: want the stale answer with TTL 30", dns.RcodeToString[resp.Rcode], resp.Answer)
	}
	if resp.UDPSize != 0 || len(resp.Pseudo) != 0 {
		t.Errorf("OPT record sent to a client without EDNS (RFC 6891)")
	}
}

// Serve-stale is on by default: with every upstream failing, the defaults
// give the stale answer.
func TestRFC8767_OnByDefault(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, func(c *config.Config) {
		d := config.DefaultConfig().Cache
		c.Cache.ServeStale = d.ServeStale
		c.Cache.StaleClientTimeoutMS = d.StaleClientTimeoutMS
	})
	prime(t, addr, "default.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "default.example.", true, true)
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || !testutil.HasEDE(resp, 3) {
		t.Fatalf("rcode %s EDE %v: want the stale answer by default", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}
}

// With serve_stale = false, failing upstreams give SERVFAIL.
func TestRFC8767_OffGivesSERVFAIL(t *testing.T) {
	t.Parallel()
	up := startFakeUpstream(t)
	addr := startStaleProxy(t, up, func(c *config.Config) { c.Cache.ServeStale = false })
	prime(t, addr, "off.example.")

	up.mode.Store(upSilent)
	resp := ask(t, addr, "off.example.", true, true)
	if resp.Rcode != dns.RcodeServerFailure || testutil.HasEDE(resp, 3) {
		t.Fatalf("rcode %s EDE %v: want SERVFAIL with serve_stale off", dns.RcodeToString[resp.Rcode], testutil.EDECodes(resp))
	}
}
