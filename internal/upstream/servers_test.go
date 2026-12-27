// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// Server behaviours of a fakeServer.
type behaviour int

const (
	answerOK    behaviour = iota // NOERROR with an A record
	answerBlock                  // NOERROR 0.0.0.0 (null_ip, a default signal)
	answerFail                   // SERVFAIL
	failError                    // a transport error at once
	failSilent                   // no reply until the query's deadline
)

// fakeServer is a programmable upstream server: it answers as its behaviour
// says, after delay, and counts its queries.
type fakeServer struct {
	name  string
	mu    sync.Mutex
	b     behaviour
	delay time.Duration
	calls atomic.Int64
}

func newFake(name string, b behaviour, delay time.Duration) *fakeServer {
	return &fakeServer{name: name, b: b, delay: delay}
}

func (f *fakeServer) set(b behaviour, delay time.Duration) {
	f.mu.Lock()
	f.b, f.delay = b, delay
	f.mu.Unlock()
}

func (f *fakeServer) String() string { return f.name }
func (f *fakeServer) Close()         {}

func (f *fakeServer) Query(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.calls.Add(1)
	f.mu.Lock()
	b, delay := f.b, f.delay
	f.mu.Unlock()
	if b == failSilent {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	resp := dnsmsg.NewReply(q)
	switch b {
	case failError:
		return nil, errors.New("connection refused")
	case answerFail:
		resp.Rcode = dns.RcodeServerFailure
	case answerOK, answerBlock:
		addr := "192.0.2.1"
		if b == answerBlock {
			addr = "0.0.0.0"
		}
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr(addr)},
		}}
	}
	return resp, nil
}

func quietLogger() *logging.Logger {
	lc := logging.DefaultConfig()
	lc.StdoutMode = "off"
	return logging.NewStdoutOnly(lc, "test")
}

// multiResolver builds a resolver whose upstream i has the servers sets[i]
// and strategy strategies[i].
func multiResolver(timeout time.Duration, strategies []string, sets ...[]*fakeServer) *Resolver {
	servers := make([][]Client, len(sets))
	opts := make([]UpstreamOptions, len(sets))
	for i, set := range sets {
		for _, f := range set {
			servers[i] = append(servers[i], f)
		}
		opts[i].Strategy = strategies[i]
	}
	return NewResolverFromServers(servers, opts, nil, timeout, quietLogger())
}

func aQuery(name string) *dns.Msg {
	q := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA)
	q.ID = dns.ID()
	return q
}

// timed runs Resolve and returns its result and duration.
func timed(r *Resolver, name string) (*FanOutResult, time.Duration) {
	start := time.Now()
	res := r.Resolve(context.Background(), aQuery(name))
	return res, time.Since(start)
}

// askedOne checks that a lookup asked a single server. One that took as long
// as a hedge, as on a stalled machine, may have asked another.
func askedOne(t *testing.T, res *FanOutResult, took time.Duration) {
	t.Helper()
	got := res.Results[0]
	if n := max(1, len(got.Attempts)) + len(got.Pending); n != 1 && took < minHedge {
		t.Errorf("%d servers asked in %v, want one", n, took)
	}
}

// markDown fails server s until it is down.
func markDown(s *server) {
	for range failThreshold {
		s.health.failed(time.Now())
	}
}

// -- health and RTT estimation --

// Response times are smoothed from the first sample on.
func TestHealth_RTTEstimate(t *testing.T) {
	var h health
	h.answered(100 * time.Millisecond)
	if h.srtt != 100*time.Millisecond || h.rttvar != 50*time.Millisecond {
		t.Fatalf("first sample: srtt=%v rttvar=%v", h.srtt, h.rttvar)
	}
	h.answered(200 * time.Millisecond)
	// Second sample.
	if h.rttvar != 62500*time.Microsecond || h.srtt != 112500*time.Microsecond {
		t.Errorf("second sample: srtt=%v rttvar=%v", h.srtt, h.rttvar)
	}
	// Within the limit.
	if got := h.hedgeAfter(time.Second); got != 362500*time.Microsecond {
		t.Errorf("hedgeAfter = %v, want 362.5ms", got)
	}
}

func TestHealth_HedgeBounds(t *testing.T) {
	var h health
	if got := h.hedgeAfter(time.Hour); got != initialRTO {
		t.Errorf("no samples: %v, want the initial RTO %v", got, initialRTO)
	}
	if got := h.hedgeAfter(300 * time.Millisecond); got != 300*time.Millisecond {
		t.Errorf("no samples, low limit: %v, want the limit", got)
	}
	for range 20 {
		h.answered(time.Millisecond)
	}
	if got := h.hedgeAfter(time.Second); got != minHedge {
		t.Errorf("fast server: %v, want the floor %v", got, minHedge)
	}
	if got := h.hedgeAfter(10 * time.Millisecond); got != 10*time.Millisecond {
		t.Errorf("limit below the floor: %v, want the limit", got)
	}
}

func TestHealth_CooldownDoublesToCap(t *testing.T) {
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, maxCooldown, maxCooldown}
	for i, w := range want {
		if got := cooldown(failThreshold + i); got != w {
			t.Errorf("cooldown after %d failures = %v, want %v", failThreshold+i, got, w)
		}
	}
	if got := cooldown(1000); got != maxCooldown {
		t.Errorf("no overflow: %v", got)
	}
}

// A server is down after failThreshold failures in a row, usable again
// once its cooldown ends, for one trial query at a time, and healthy after
// an answer.
func TestHealth_CircuitBreaker(t *testing.T) {
	var h health
	usable := func(at time.Time) bool {
		ok, _ := h.take(at)
		return ok
	}
	now := time.Now()
	h.failed(now)
	if !usable(now) {
		t.Fatal("one failure must not take a server down")
	}
	h.answered(10 * time.Millisecond)
	h.failed(now)
	if !usable(now) {
		t.Fatal("an answer resets the failure count")
	}
	h.failed(now)
	if usable(now) {
		t.Fatal("two failures in a row take the server down")
	}
	later := now.Add(minCooldown)
	if ok, trial := h.take(later); !ok || !trial {
		t.Fatal("once the cooldown ends, one lookup takes the trial")
	}
	if usable(later) {
		t.Fatal("only one trial query at a time")
	}
	h.release()
	if ok, trial := h.take(later); !ok || !trial {
		t.Fatal("a released trial can be taken again")
	}
	h.started()
	h.failed(later)
	if usable(later.Add(minCooldown)) || !usable(later.Add(2*minCooldown)) {
		t.Fatal("a failed trial doubles the cooldown")
	}
	h.started()
	h.answered(10 * time.Millisecond)
	if !usable(later) || h.fails != 0 {
		t.Fatal("an answered trial makes the server healthy")
	}
}

// Lookups that start together take a recovering server's trial once: the
// others skip it.
func TestHealth_TrialTakenOnce(t *testing.T) {
	var h health
	now := time.Now()
	for range failThreshold {
		h.failed(now)
	}
	later := now.Add(minCooldown)
	var won atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, trial := h.take(later); trial {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Errorf("%d lookups took the trial, want 1", won.Load())
	}
}

// A trial taken by a lookup that did not reach the server is given back:
// the next lookup can try it.
func TestFailover_UnusedTrialReleased(t *testing.T) {
	a, b := newFake("a", answerOK, 0), newFake("b", answerOK, 0)
	r := multiResolver(time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	defer r.Close()
	srvB := r.ups[0].servers[1]
	for range failThreshold {
		srvB.health.failed(time.Now().Add(-minCooldown))
	}
	// b's cooldown has ended: this lookup takes its trial, but a answers
	// first and b is not asked.
	timed(r, "example.com.")
	if b.calls.Load() != 0 {
		t.Fatalf("b asked %d times, want 0", b.calls.Load())
	}
	if ok, _ := srvB.health.take(time.Now()); !ok {
		t.Fatal("the unused trial must be given back")
	}
}

// fastest with every server down asks them all at once: a silent one does
// not hold up one that has recovered.
func TestFastest_AllDownAskedTogether(t *testing.T) {
	a, b := newFake("a", failSilent, 0), newFake("b", answerOK, 0)
	r := multiResolver(2*time.Second, []string{config.StrategyFastest}, []*fakeServer{a, b})
	defer r.Close()
	markDown(r.ups[0].servers[0])
	markDown(r.ups[0].servers[1])
	res, took := timed(r, "example.com.")
	if !res.Cacheable || res.Results[0].Client != "b" || took > time.Second {
		t.Errorf("client=%q took=%v, want b well before the timeout", res.Results[0].Client, took)
	}
}

// fastest brings in a down server when every usable one is slow, after the
// hedge delay, instead of waiting for the timeout.
func TestFastest_SlowUsableServersHedged(t *testing.T) {
	a, b := newFake("a", failSilent, 0), newFake("b", answerOK, 0)
	r := multiResolver(2*time.Second, []string{config.StrategyFastest}, []*fakeServer{a, b})
	defer r.Close()
	markDown(r.ups[0].servers[1])
	res, took := timed(r, "example.com.")
	if !res.Cacheable || res.Results[0].Client != "b" || took >= time.Second+500*time.Millisecond {
		t.Errorf("client=%q took=%v, want b after the hedge delay", res.Results[0].Client, took)
	}
}

// -- strategies --

// With no strategy set, every healthy server is asked and the first answer
// wins.
func TestDefaultStrategy_AsksEveryServer(t *testing.T) {
	slow, fast := newFake("slow", answerOK, time.Second), newFake("fast", answerOK, 0)
	r := multiResolver(2*time.Second, []string{""}, []*fakeServer{slow, fast})
	res, took := timed(r, "x.example.")
	if res.BestResponse == nil || took >= time.Second {
		t.Errorf("want the fast server's answer before the slow one's: took %v, %+v", took, res)
	}
}

// failover asks only the first server while it is healthy: one query per
// lookup, not one per server.
func TestFailover_OneQueryPerLookup(t *testing.T) {
	a, b := newFake("a", answerOK, 0), newFake("b", answerOK, 0)
	r := multiResolver(time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	for range 10 {
		res, took := timed(r, "example.com.")
		if !res.Cacheable || (res.Results[0].Client != "a" && took < minHedge) {
			t.Fatalf("result %+v", res.Results[0])
		}
		askedOne(t, res, took)
	}
	if a.calls.Load() != 10 {
		t.Errorf("a asked %d times, want 10", a.calls.Load())
	}
	if n := r.Upstreams(); n != 1 {
		t.Errorf("Upstreams() = %d, want 1 query per fan-out", n)
	}
}

// An error hands over to the next server at once, and the answer is
// cacheable: the upstream answered.
func TestFailover_ErrorHandsOverAtOnce(t *testing.T) {
	a, b := newFake("a", failError, 0), newFake("b", answerOK, 0)
	r := multiResolver(2*time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	res, took := timed(r, "example.com.")
	if took > timingSlack { // the hedge of a server with no RTT yet is 1s
		t.Errorf("took %v; an error must not wait for a hedge", took)
	}
	got := res.Results[0]
	if !res.Cacheable || got.Client != "b" || len(got.Attempts) != 2 || len(got.Pending) != 0 {
		t.Errorf("want b's answer, cacheable, with 2 attempts: %+v", got)
	}
}

// A SERVFAIL answer is not usable, so the next server is asked; but the
// server replied, so it stays healthy.
func TestFailover_ServFailTriesNextKeepsHealth(t *testing.T) {
	a, b := newFake("a", answerFail, 0), newFake("b", answerOK, 0)
	r := multiResolver(time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	for range 3 {
		if res, _ := timed(r, "example.com."); res.Results[0].Client != "b" {
			t.Fatalf("want b's answer, got %+v", res.Results[0])
		}
	}
	if a.calls.Load() != 3 {
		t.Errorf("a asked %d times; a SERVFAIL must not take it down", a.calls.Load())
	}
}

// A server that fails twice in a row is skipped; after its cooldown one
// query tries it again, and an answer brings it back.
func TestFailover_DownServerSkippedAndRecovers(t *testing.T) {
	a, b := newFake("a", failError, 0), newFake("b", answerOK, 0)
	r := multiResolver(time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	for range 2 {
		timed(r, "example.com.")
	}
	for range 5 {
		timed(r, "example.com.")
	}
	if a.calls.Load() != 2 {
		t.Fatalf("a asked %d times; once down it must be skipped", a.calls.Load())
	}
	a.set(answerOK, 0)
	srv := r.ups[0].servers[0]
	srv.health.mu.Lock()
	srv.health.downUntil = time.Now().Add(-time.Millisecond)
	srv.health.mu.Unlock()
	if res, _ := timed(r, "example.com."); res.Results[0].Client != "a" {
		t.Fatalf("after the cooldown the trial query goes to a: %+v", res.Results[0])
	}
	if res, _ := timed(r, "example.com."); res.Results[0].Client != "a" {
		t.Fatal("a answered its trial, so it is healthy again")
	}
}

// A server slower than its usual time is hedged: the next server is asked
// too and its answer used, without waiting for the slow one. The slow
// server's late answer still counts for its health.
func TestFailover_SlowServerIsHedged(t *testing.T) {
	a, b := newFake("a", answerOK, 0), newFake("b", answerOK, 0)
	r := multiResolver(2*time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	for range 10 {
		timed(r, "example.com.") // a's RTT estimate: about 0, hedge at minHedge
	}
	a.set(answerOK, 900*time.Millisecond)
	res, took := timed(r, "example.com.")
	got := res.Results[0]
	if got.Client != "b" || took > minHedge+timingSlack {
		t.Fatalf("want b's answer soon after the hedge, got %s after %v", got.Client, took)
	}
	if len(got.Pending) != 1 || got.Pending[0].Address != "a" {
		t.Errorf("a should be listed as still pending: %+v", got.Pending)
	}
	// a answers late: alive, not failed.
	time.Sleep(1100 * time.Millisecond)
	srv := r.ups[0].servers[0]
	srv.health.mu.Lock()
	fails, srtt := srv.health.fails, srv.health.srtt
	srv.health.mu.Unlock()
	if fails != 0 || srtt < 10*time.Millisecond {
		t.Errorf("a's late answer must update its RTT, not fail it: fails=%d srtt=%v", fails, srtt)
	}
}

// A silent server costs the hedge delay, not the whole timeout, and once it
// has timed out twice it is skipped, so lookups no longer wait for it.
func TestFailover_SilentServer(t *testing.T) {
	a, b := newFake("a", failSilent, 0), newFake("b", answerOK, 0)
	const timeout = 600 * time.Millisecond
	r := multiResolver(timeout, []string{config.StrategyFailover}, []*fakeServer{a, b})
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "b" || took >= timeout || took < timeout/2-50*time.Millisecond {
		t.Fatalf("want b's answer after about timeout/2 (the cap for a server with no RTT yet), got %s after %v", res.Results[0].Client, took)
	}
	if !res.Cacheable {
		t.Error("the upstream answered, so the result is cacheable")
	}
	timed(r, "example.com.")
	time.Sleep(timeout) // let a's two queries reach their deadline
	before := a.calls.Load()
	res, took = timed(r, "example.com.")
	if a.calls.Load() != before || took >= timeout/2 || res.Results[0].Client != "b" {
		t.Errorf("a should be down and skipped: calls %d -> %d, took %v", before, a.calls.Load(), took)
	}
}

func TestRoundRobin_Rotates(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 0), newFake("b", answerOK, 0), newFake("c", answerOK, 0)}
	r := multiResolver(time.Second, []string{config.StrategyRoundRobin}, fs)
	for range 9 {
		res, took := timed(r, "example.com.")
		askedOne(t, res, took)
	}
	for _, f := range fs {
		if f.calls.Load() < 3 {
			t.Errorf("%s asked %d times, want 3", f.name, f.calls.Load())
		}
	}
}

func TestRoundRobin_SkipsDownServer(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 0), newFake("b", answerOK, 0), newFake("c", answerOK, 0)}
	r := multiResolver(time.Second, []string{config.StrategyRoundRobin}, fs)
	markDown(r.ups[0].servers[1])
	for range 12 {
		if res, _ := timed(r, "example.com."); res.Results[0].Client == "b" {
			t.Fatal("a down server must not be asked")
		}
	}
	if fs[1].calls.Load() != 0 || fs[0].calls.Load() < 4 || fs[2].calls.Load() < 4 {
		t.Errorf("calls a=%d b=%d c=%d", fs[0].calls.Load(), fs[1].calls.Load(), fs[2].calls.Load())
	}
}

func TestRandom_SpreadsOneQueryPerLookup(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 0), newFake("b", answerOK, 0), newFake("c", answerOK, 0)}
	r := multiResolver(time.Second, []string{config.StrategyRandom}, fs)
	const n = 600
	for range n {
		res, took := timed(r, "example.com.")
		askedOne(t, res, took)
	}
	for _, f := range fs {
		c := f.calls.Load()
		if c < n/6 { // expected n/3; this bound fails with negligible odds
			t.Errorf("%s asked %d of %d times", f.name, c, n)
		}
	}
}

// fastest asks every healthy server at once and uses the first usable
// answer.
func TestFastest_FirstUsableAnswerWins(t *testing.T) {
	slow, fast := newFake("slow", answerOK, time.Second), newFake("fast", answerOK, 0)
	r := multiResolver(2*time.Second, []string{config.StrategyFastest}, []*fakeServer{slow, fast})
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "fast" || took > timingSlack {
		t.Errorf("want the fast answer at once: %s after %v", res.Results[0].Client, took)
	}
	// The slow server's query may still be starting when the fast answer
	// is returned.
	for end := time.Now().Add(time.Second); slow.calls.Load() == 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if slow.calls.Load() != 1 || fast.calls.Load() != 1 {
		t.Error("fastest asks every server")
	}
	if n := r.Upstreams(); n != 2 {
		t.Errorf("Upstreams() = %d, want 2 (one per server)", n)
	}

	// A failure is not an answer: the slower server's answer is used.
	fast.set(failError, 0)
	if res, _ := timed(r, "example.com."); res.Results[0].Client != "slow" || !res.Results[0].OK() {
		t.Errorf("want the slow server's answer when the fast one fails: %+v", res.Results[0])
	}
}

func TestFastest_SkipsDownServer(t *testing.T) {
	a, b := newFake("a", answerOK, 0), newFake("b", answerOK, 0)
	r := multiResolver(time.Second, []string{config.StrategyFastest}, []*fakeServer{a, b})
	markDown(r.ups[0].servers[0])
	timed(r, "example.com.")
	if a.calls.Load() != 0 || b.calls.Load() != 1 {
		t.Errorf("calls a=%d b=%d; a down server is not asked", a.calls.Load(), b.calls.Load())
	}
}

// With every server down, they are asked anyway, in order.
func TestAllServersDown_StillAsked(t *testing.T) {
	for _, st := range []string{config.StrategyFailover, config.StrategyRoundRobin, config.StrategyRandom, config.StrategyFastest, config.StrategyAdaptive} {
		a, b := newFake("a", answerOK, 0), newFake("b", answerOK, 0)
		r := multiResolver(time.Second, []string{st}, []*fakeServer{a, b})
		markDown(r.ups[0].servers[0])
		markDown(r.ups[0].servers[1])
		if res, _ := timed(r, "example.com."); !res.Results[0].OK() {
			t.Errorf("%s: with every server down the lookup must still be tried", st)
		}
	}
}

// When every server fails, a reply (SERVFAIL) is preferred over an error,
// and the lookup is not cacheable.
func TestAllServersFail(t *testing.T) {
	a, b := newFake("a", failError, 0), newFake("b", answerFail, 0)
	r := multiResolver(time.Second, []string{config.StrategyFailover}, []*fakeServer{a, b})
	res, _ := timed(r, "example.com.")
	got := res.Results[0]
	if got.OK() || got.Msg == nil || got.Msg.Rcode != dns.RcodeServerFailure || res.Cacheable {
		t.Errorf("want the SERVFAIL reply, uncacheable: %+v", got)
	}
	if res.BestResponse != nil {
		t.Error("no usable answer: the caller builds the SERVFAIL")
	}
}

// Every server silent: the lookup still ends at the timeout.
func TestAllServersSilent_BoundedByTimeout(t *testing.T) {
	const timeout = 400 * time.Millisecond
	fs := []*fakeServer{newFake("a", failSilent, 0), newFake("b", failSilent, 0), newFake("c", failSilent, 0)}
	for _, st := range []string{config.StrategyFailover, config.StrategyFastest, config.StrategyAdaptive} {
		r := multiResolver(timeout, []string{st}, fs)
		_, took := timed(r, "example.com.")
		if took > timeout+timingSlack {
			t.Errorf("%s: took %v, timeout %v", st, took, timeout)
		}
	}
}

// -- block consensus --

// An upstream with several servers is one vote: a block from its serving
// server wins, named by the upstream's name; and another upstream's block
// wins over its allowed answer.
func TestServers_BlockWins(t *testing.T) {
	cfA := newFake("https://cf.example/dns-query", answerBlock, 0)
	cfB := newFake("cf.example:853", answerBlock, 0)
	servers := [][]Client{{cfA, cfB}}
	r := NewResolverFromServers(servers, []UpstreamOptions{{Name: "Cloudflare", Strategy: config.StrategyFailover}}, nil, time.Second, quietLogger())
	res, _ := timed(r, "ads.example.")
	if !res.Blocked || res.BlockedByName != "Cloudflare" || res.BlockedBy != "https://cf.example/dns-query" {
		t.Errorf("blocked=%v by %q (%q)", res.Blocked, res.BlockedByName, res.BlockedBy)
	}

	// Upstream 0 allows on its secondary after the primary failed;
	// upstream 1 blocks. Block wins.
	a, b := newFake("a", failError, 0), newFake("b", answerOK, 0)
	q9 := newFake("q9", answerBlock, 0)
	r = multiResolver(time.Second, []string{config.StrategyFailover, ""}, []*fakeServer{a, b}, []*fakeServer{q9})
	if res, _ := timed(r, "ads.example."); !res.Blocked || res.BlockedBy != "q9" {
		t.Errorf("another upstream's block must win: %+v", res)
	}
}

// The first usable answer of an upstream is its answer: a later answer from
// another of its servers is not used. This is why one upstream's servers
// must share a block list.
func TestServers_FirstAnswerIsTheUpstreamsAnswer(t *testing.T) {
	allow, block := newFake("allow", answerOK, 0), newFake("block", answerBlock, 200*time.Millisecond)
	r := multiResolver(time.Second, []string{config.StrategyFastest}, []*fakeServer{allow, block})
	if res, _ := timed(r, "x.example."); res.Blocked {
		t.Error("the first usable answer decides for the upstream")
	}
}

// -- construction, stats --

func TestNewResolver_Servers(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{
		{
			Name:     "Provider",
			Strategy: config.StrategyRoundRobin,
			TLS:      &config.ClientTLS{Settings: tlspolicy.Settings{Profile: "pqc"}},
			Servers: []config.UpstreamEndpoint{
				{Address: "127.0.0.1:853", Protocol: "dot"},
				{Address: "127.0.0.2:853", Protocol: "dot", TLS: &config.ClientTLS{Settings: tlspolicy.Settings{Profile: "legacy"}}},
				{Address: "127.0.0.1:53", Protocol: "udp"},
			},
		},
		{Address: "127.0.0.3:53", Protocol: "udp"},
	}
	if _, errs := cfg.Validate(); len(errs) > 0 {
		t.Fatalf("config invalid: %v", errs)
	}
	r, err := NewResolver(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.ups) != 2 || len(r.ups[0].servers) != 3 || len(r.ups[1].servers) != 1 {
		t.Fatalf("want 2 upstreams with 3 and 1 servers, got %d", len(r.ups))
	}
	u := r.ups[0]
	if u.opts.Name != "Provider" || u.opts.Strategy != config.StrategyRoundRobin {
		t.Errorf("upstream options %+v", u.opts)
	}
	inherited := u.servers[0].client.(*DoTClient).tlsConfig
	own := u.servers[1].client.(*DoTClient).tlsConfig
	if len(inherited.CurvePreferences) != 3 {
		t.Errorf("server 0 should inherit the upstream's pqc profile: %v", inherited.CurvePreferences)
	}
	if own.MinVersion != 0x0303 {
		t.Errorf("server 1's own tls (legacy) should override: min version %x", own.MinVersion)
	}
	if r.ups[1].opts.Name != "" || r.ups[1].opts.Strategy != config.StrategyFastest {
		t.Errorf("single-server defaults: %+v", r.ups[1].opts)
	}

	st := r.Stats()
	if len(st) != 2 || len(st[0].Servers) != 3 || len(st[1].Servers) != 1 {
		t.Fatalf("stats lists every upstream with its servers: %+v", st)
	}
	if p := st[0]; p.Name != "Provider" || p.Strategy != config.StrategyRoundRobin || p.Servers[2].Name != "Provider" || p.Servers[2].Protocol != "udp" {
		t.Errorf("first upstream: %+v", p)
	}
	if o := st[1]; o.Name != "" || o.Strategy != "" || o.Servers[0].UpstreamIndex != 1 {
		t.Errorf("single-server upstream: %+v", o)
	}
}

// Many concurrent lookups over servers that fail, hang and answer: the
// race detector checks the health and ordering state.
func TestServers_Concurrent(t *testing.T) {
	fs := []*fakeServer{
		newFake("a", failError, 0),
		newFake("b", answerOK, 5*time.Millisecond),
		newFake("c", answerFail, 0),
		newFake("d", failSilent, 0),
	}
	for _, st := range []string{config.StrategyFailover, config.StrategyRoundRobin, config.StrategyRandom, config.StrategyFastest, config.StrategyAdaptive} {
		r := multiResolver(300*time.Millisecond, []string{st, ""}, fs, []*fakeServer{newFake("e", answerOK, 0)})
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				res := r.Resolve(context.Background(), aQuery("example.com."))
				if res.BestResponse == nil {
					t.Errorf("%s: no answer", st)
				}
			})
		}
		wg.Wait()
		_ = r.Stats()
	}
}

// A socket deadline (what a plain client hits when a server is silent) and
// a cancelled query count as timeouts; a server's error text that only
// mentions a timeout is an error.
func TestRecord_TimeoutsByType(t *testing.T) {
	var c queryCounters
	c.record(&Result{Err: fmt.Errorf("read udp: %w", os.ErrDeadlineExceeded)}, time.Second, false)
	c.record(&Result{Err: fmt.Errorf("query: %w", context.Canceled)}, time.Second, false)
	c.record(&Result{Err: errors.New("connection refused")}, time.Millisecond, false)
	c.record(&Result{Err: errors.New("doh: HTTP 504 Gateway Timeout")}, time.Millisecond, false)
	if c.timeouts.Load() != 2 || c.errors.Load() != 2 {
		t.Errorf("timeouts=%d errors=%d, want 2 and 2", c.timeouts.Load(), c.errors.Load())
	}
}

func TestAddUpstream_ServerCount(t *testing.T) {
	for _, n := range []int{0, maxServers + 1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%d servers: want a panic", n)
				}
			}()
			clients := make([]Client, n)
			for i := range clients {
				clients[i] = newFake(fmt.Sprint(i), answerOK, 0)
			}
			NewResolverFromServers([][]Client{clients}, nil, nil, time.Second, quietLogger())
		}()
	}
}

// -- first queries --

// sent returns the servers a lookup's first queries go to.
func sent(r *Resolver) []string {
	lookups := make([]*serverLookup, len(r.ups))
	for i := range lookups {
		lookups[i] = r.newLookup(i, aQuery("example.com."), "example.com", time.Now())
	}
	var out []string
	next := map[*serverLookup]int{}
	for _, l := range firstQueries(lookups) {
		out = append(out, l.order[next[l]].client.String())
		next[l]++
	}
	return out
}

func fakes(names ...string) []*fakeServer {
	var out []*fakeServer
	for _, n := range names {
		out = append(out, newFake(n, answerOK, 0))
	}
	return out
}

func TestFirstQueries_Fastest(t *testing.T) {
	r := multiResolver(time.Second, []string{config.StrategyFastest, config.StrategyFastest, config.StrategyFastest},
		fakes("a1", "a2", "a3"), fakes("b1"), fakes("c1", "c2"))
	want := []string{"a1", "b1", "c1", "a2", "c2", "a3"}
	if got := sent(r); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}

func TestFirstQueries_MixedStrategies(t *testing.T) {
	r := multiResolver(time.Second, []string{config.StrategyFastest, config.StrategyFailover, config.StrategyAdaptive, config.StrategyRoundRobin},
		fakes("a1", "a2"), fakes("b1", "b2"), fakes("c1", "c2"), fakes("d1", "d2"))
	want := []string{"a1", "b1", "c1", "d1", "a2", "c2"}
	if got := sent(r); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}

func TestFirstQueries_SkipsDownServer(t *testing.T) {
	r := multiResolver(time.Second, []string{config.StrategyFastest, config.StrategyFastest},
		fakes("a1", "a2", "a3"), fakes("b1", "b2"))
	markDown(r.ups[0].servers[0])
	want := []string{"a2", "b1", "a3", "b2"}
	if got := sent(r); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}
