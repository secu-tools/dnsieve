// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/secu-tools/dnsieve/internal/config"
)

// -- score --

func rated(score time.Duration) *health { return &health{score: score, rated: true} }

func TestRate_Steps(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name   string
		h      *health
		rtt    time.Duration
		usable bool
		want   time.Duration
	}{
		{"first reply sets it", &health{}, 80 * ms, true, 80 * ms},
		{"first reply unusable", &health{}, 80 * ms, false, 130 * ms},
		{"same time", rated(80 * ms), 80 * ms, true, 80 * ms},
		{"faster: a quarter of the way", rated(100 * ms), 20 * ms, true, 80 * ms},
		{"a little slower: an eighth of the way", rated(100 * ms), 180 * ms, true, 110 * ms},
		{"much slower: capped at its own value", rated(160 * ms), 5 * time.Second, true, 180 * ms},
		{"much slower, low score: capped at minScoreStep", rated(20 * ms), 5 * time.Second, true, 26250 * time.Microsecond},
		{"unusable counts as slow, however fast", rated(160 * ms), ms, false, 180 * ms},
	} {
		tc.h.rate(tc.rtt, tc.usable)
		if tc.h.score != tc.want || !tc.h.rated {
			t.Errorf("%s: score %v (rated %v), want %v", tc.name, tc.h.score, tc.h.rated, tc.want)
		}
	}
}

// Failures raise the score of a rated server without limitless growth, and
// do not rate a server that never answered.
func TestRate_Failures(t *testing.T) {
	h := rated(160 * time.Millisecond)
	h.failed(time.Now())
	if h.score != 180*time.Millisecond {
		t.Errorf("score after a failure = %v, want 180ms", h.score)
	}
	for range 10000 {
		h.failed(time.Now())
	}
	if h.score <= 0 || h.score > maxCooldown {
		t.Errorf("score after many failures = %v, want at most %v", h.score, maxCooldown)
	}
	var fresh health
	fresh.failed(time.Now())
	if fresh.rated {
		t.Error("a server that never answered must stay unrated")
	}
}

func TestStanding_Order(t *testing.T) {
	// Best first.
	order := []standing{
		{rated: true, score: 10},
		{rated: true, score: 20},
		{},
		{failing: true, rated: true, score: 1},
		{failing: true},
	}
	for i, a := range order {
		for j, b := range order {
			got := a.compare(b)
			if (i < j && got >= 0) || (i > j && got <= 0) || (i == j && got != 0) {
				t.Errorf("compare(%+v, %+v) = %d", a, b, got)
			}
		}
	}
}

// -- simulated traffic --

// sim runs adaptive's server choice over simulated response times, without
// waiting for them.
type sim struct {
	u     *upstreamSet
	calls []int // queries per server
	first []int // lookups whose first server was this one
}

func newSim(n int) *sim {
	s := &sim{u: &upstreamSet{opts: UpstreamOptions{Strategy: config.StrategyAdaptive}}, calls: make([]int, n), first: make([]int, n)}
	for i := range n {
		s.u.servers = append(s.u.servers, &server{client: newFake(fmt.Sprint(i), answerOK, 0)})
	}
	return s
}

func (s *sim) reset() { clear(s.calls); clear(s.first) }

// run does n lookups; rtt gives each server's response time, and usable
// whether its reply is usable (nil: always).
func (s *sim) run(n int, rtt func(server int) time.Duration, usable func(server int) bool) {
	index := map[*server]int{}
	for i, srv := range s.u.servers {
		index[srv] = i
	}
	now := time.Now()
	for range n {
		order, ready, trials := s.u.order(now)
		compare := s.u.rank(order[:ready], trials)
		s.first[index[order[0]]]++
		for _, srv := range order[:1+compare] {
			i := index[srv]
			s.calls[i]++
			d := rtt(i)
			srv.health.answered(d)
			srv.health.rate(d, usable == nil || usable(i))
		}
	}
}

func fixed(ds ...time.Duration) func(int) time.Duration {
	return func(i int) time.Duration { return ds[i] * time.Millisecond }
}

// The fastest server is found wherever it is listed, and gets every lookup.
func TestAdaptive_PicksFastest(t *testing.T) {
	for best := range 4 {
		s := newSim(4)
		ds := []time.Duration{50, 50, 50, 50}
		ds[best] = 20
		s.run(1, fixed(ds...), nil) // learns all four
		s.reset()
		s.run(1000, fixed(ds...), nil)
		if s.first[best] != 1000 {
			t.Errorf("server %d is fastest; lookups per server %v", best, s.first)
		}
	}
}

// Few extra queries are sent, however many servers there are, and every
// other server gets its turn.
func TestAdaptive_QueryCost(t *testing.T) {
	for _, n := range []int{2, 3, 16} {
		s := newSim(n)
		ds := make([]time.Duration, n)
		for i := range ds {
			ds[i] = time.Duration(20 + i)
		}
		s.run(1, fixed(ds...), nil)
		s.reset()
		lookups := compareEvery * n * 5
		s.run(lookups, fixed(ds...), nil)
		total := 0
		for i, c := range s.calls {
			total += c
			if c == 0 {
				t.Errorf("%d servers: server %d is never compared", n, i)
			}
		}
		if want := lookups + lookups*compareRun/compareEvery; total != want {
			t.Errorf("%d servers: %d queries for %d lookups, want %d", n, total, lookups, want)
		}
	}
}

// When the server in use gets slower than another, lookups move within a few
// queries; when it recovers, they move back.
func TestAdaptive_FollowsChanges(t *testing.T) {
	s := newSim(2)
	s.run(200, fixed(20, 40), nil)
	s.reset()
	s.run(30, fixed(300, 40), nil)
	if s.first[0] > 10 {
		t.Errorf("a server that got slow kept %d lookups, want at most 10", s.first[0])
	}
	s.run(1000, fixed(300, 40), nil)
	s.reset()
	s.run(400, fixed(20, 40), nil)
	s.reset()
	s.run(100, fixed(20, 40), nil)
	if s.first[0] != 100 {
		t.Errorf("the recovered server got %d of 100 lookups, want all", s.first[0])
	}
}

// Occasional very slow answers must not push lookups to a slower server.
func TestAdaptive_IgnoresOccasionalSlowAnswers(t *testing.T) {
	for seed := range uint64(20) {
		rnd := rand.New(rand.NewPCG(seed, 1))
		s := newSim(2)
		rtt := func(i int) time.Duration {
			d := []float64{20, 60}[i] * (0.8 + 0.4*rnd.Float64())
			if rnd.IntN(10) == 0 {
				d += 200 + 1300*rnd.Float64()
			}
			return time.Duration(d * float64(time.Millisecond))
		}
		s.run(500, rtt, nil)
		s.reset()
		s.run(5000, rtt, nil)
		if s.first[0] < 4500 {
			t.Errorf("seed %d: the faster server got %d of 5000 lookups", seed, s.first[0])
		}
	}
}

// A server that answers fast but refuses everything loses its place, and
// gets it back when it works again.
func TestAdaptive_LeavesServerWithUnusableReplies(t *testing.T) {
	s := newSim(2)
	s.run(100, fixed(10, 40), nil)
	s.reset()
	s.run(100, fixed(1, 40), func(i int) bool { return i != 0 })
	if s.first[0] > 10 {
		t.Errorf("the refusing server kept %d of 100 lookups", s.first[0])
	}
	s.run(500, fixed(10, 40), nil)
	s.reset()
	s.run(100, fixed(10, 40), nil)
	if s.first[0] != 100 {
		t.Errorf("the working server got %d of 100 lookups, want all", s.first[0])
	}
}

// -- lookups --

// adaptiveResolver has one adaptive upstream whose servers have answered
// already, with the given scores.
func adaptiveResolver(timeout time.Duration, fs []*fakeServer, scores ...time.Duration) *Resolver {
	r := multiResolver(timeout, []string{config.StrategyAdaptive}, fs)
	for i, d := range scores {
		h := &r.ups[0].servers[i].health
		h.answered(d)
		h.rate(d, true)
	}
	return r
}

func calls(fs []*fakeServer) []int64 {
	out := make([]int64, len(fs))
	for i, f := range fs {
		out[i] = f.calls.Load()
	}
	return out
}

// waitCalls waits until f has been asked n times: a lookup may return before
// all of its queries have started.
func waitCalls(t *testing.T, f *fakeServer, n int64) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); f.calls.Load() < n && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if got := f.calls.Load(); got != n {
		t.Errorf("%s asked %d times, want %d", f.name, got, n)
	}
}

// compareNext makes the next lookup one that compares servers.
func compareNext(r *Resolver) { r.ups[0].next.Store(compareEvery - compareRun) }

// The first lookup asks every server and uses the first answer; the next
// ones ask the server that was fastest.
func TestAdaptive_LearnsFromFirstLookup(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 150*time.Millisecond), newFake("b", answerOK, 0), newFake("c", answerOK, 150*time.Millisecond)}
	r := multiResolver(2*time.Second, []string{config.StrategyAdaptive}, fs)
	if res, _ := timed(r, "example.com."); res.Results[0].Client != "b" {
		t.Fatalf("first lookup answered by %s, want b", res.Results[0].Client)
	}
	time.Sleep(300 * time.Millisecond) // a and c answer
	if got := calls(fs); got[0] != 1 || got[1] != 1 || got[2] != 1 {
		t.Errorf("calls %v, want [1 1 1]", got)
	}
	for range 10 {
		res, took := timed(r, "example.com.")
		if res.Results[0].Client != "b" {
			t.Fatalf("answered by %s, want b", res.Results[0].Client)
		}
		askedOne(t, res, took)
	}
	if n := r.Upstreams(); n != 1 {
		t.Errorf("Upstreams() = %d, want 1 query per fan-out", n)
	}
}

// Comparing does not delay the client, even with a server that is silent.
func TestAdaptive_CompareDoesNotDelay(t *testing.T) {
	for _, b := range []behaviour{answerOK, failSilent} {
		fs := []*fakeServer{newFake("a", answerOK, 0), newFake("b", b, time.Second)}
		r := adaptiveResolver(1500*time.Millisecond, fs, time.Millisecond, time.Second)
		compareNext(r)
		res, took := timed(r, "example.com.")
		if res.Results[0].Client != "a" || took > 500*time.Millisecond {
			t.Errorf("answered by %s after %v, want a at once", res.Results[0].Client, took)
		}
		if p := res.Results[0].Pending; len(p) != 1 || p[0].Address != "b" {
			t.Errorf("b should have been asked too: pending %+v", p)
		}
	}
}

// A compared server that fails is not replaced by yet another one: the best
// server is still to answer.
func TestAdaptive_FailedCompareAsksNoOther(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 150*time.Millisecond), newFake("b", failError, 0), newFake("c", answerOK, 0)}
	r := adaptiveResolver(2*time.Second, fs, 300*time.Millisecond, 400*time.Millisecond, 500*time.Millisecond)
	// The server compared is the one listed at lookup/compareEvery.
	r.ups[0].next.Store(2*compareEvery - compareRun)
	res, _ := timed(r, "example.com.")
	waitCalls(t, fs[1], 1)
	if got := calls(fs); res.Results[0].Client != "a" || got[0] != 1 || got[1] != 1 || got[2] != 0 {
		t.Errorf("answered by %s, calls %v, want a and [1 1 0]", res.Results[0].Client, got)
	}
}

// An error of the best server hands over at once, and later lookups start
// with the other server.
func TestAdaptive_ErrorHandsOverAtOnce(t *testing.T) {
	fs := []*fakeServer{newFake("a", failError, 0), newFake("b", answerOK, 0)}
	r := adaptiveResolver(2*time.Second, fs, 100*time.Millisecond, 200*time.Millisecond)
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "b" || !res.Cacheable || took > 400*time.Millisecond {
		t.Errorf("answered by %s after %v, want b at once (a's hedge is 300ms)", res.Results[0].Client, took)
	}
	for range 5 {
		timed(r, "example.com.")
	}
	if got := calls(fs); got[0] != 1 {
		t.Errorf("a asked %d times; after a failure another server goes first", got[0])
	}
}

// The best server's error hands over at once even while a compared server is
// still to answer.
func TestAdaptive_ErrorDuringCompare(t *testing.T) {
	fs := []*fakeServer{newFake("a", failError, 0), newFake("b", failSilent, 0), newFake("c", answerOK, 0)}
	r := adaptiveResolver(3*time.Second, fs, 400*time.Millisecond, 500*time.Millisecond, 600*time.Millisecond)
	r.ups[0].next.Store(2*compareEvery - compareRun)
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "c" || took > time.Second {
		t.Errorf("answered by %s after %v, want c at once", res.Results[0].Client, took)
	}
	waitCalls(t, fs[1], 1)
}

// A best server that goes silent costs the hedge delay, not the timeout.
func TestAdaptive_SilentServerIsHedged(t *testing.T) {
	fs := []*fakeServer{newFake("a", failSilent, 0), newFake("b", answerOK, 0)}
	r := adaptiveResolver(3*time.Second, fs, 5*time.Millisecond, 20*time.Millisecond)
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "b" || took < minHedge || took > minHedge+timingSlack {
		t.Errorf("answered by %s after %v, want b after about %v", res.Results[0].Client, took, minHedge)
	}
}

// With a compared server in flight, the hedge still follows the best
// server's usual time, not the compared one's.
func TestAdaptive_HedgeFollowsBest(t *testing.T) {
	fs := []*fakeServer{newFake("a", failSilent, 0), newFake("b", failSilent, 0), newFake("c", answerOK, 0)}
	r := adaptiveResolver(4*time.Second, fs, 5*time.Millisecond, 600*time.Millisecond, 700*time.Millisecond)
	r.ups[0].next.Store(2*compareEvery - compareRun)
	if res, took := timed(r, "example.com."); res.Results[0].Client != "c" || took > time.Second {
		t.Errorf("answered by %s after %v, want c after about %v", res.Results[0].Client, took, minHedge)
	}
}

// The best server need not be the one listed first.
func TestAdaptive_HedgeWhenBestListedSecond(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 0), newFake("b", failSilent, 0)}
	r := adaptiveResolver(4*time.Second, fs, 700*time.Millisecond, 5*time.Millisecond)
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "a" || took > minHedge+timingSlack {
		t.Errorf("answered by %s after %v, want a after about %v", res.Results[0].Client, took, minHedge)
	}
}

// A down server is not asked until its cooldown ends. Its trial then goes
// along with a lookup, which does not wait for it; an answer brings it back.
func TestAdaptive_DownServerRecovers(t *testing.T) {
	fs := []*fakeServer{newFake("a", failSilent, 0), newFake("b", answerOK, 0)}
	r := adaptiveResolver(time.Second, fs, 5*time.Millisecond, 20*time.Millisecond)
	srv := r.ups[0].servers[0]
	markDown(srv)
	for range 5 {
		timed(r, "example.com.")
	}
	if got := calls(fs); got[0] != 0 {
		t.Fatalf("a down server was asked %d times", got[0])
	}
	endCooldown := func() {
		srv.health.mu.Lock()
		srv.health.downUntil = time.Now().Add(-time.Millisecond)
		srv.health.mu.Unlock()
	}

	endCooldown()
	res, took := timed(r, "example.com.")
	if res.Results[0].Client != "b" || took > 500*time.Millisecond {
		t.Fatalf("trial: answered by %s after %v, want b at once", res.Results[0].Client, took)
	}
	waitCalls(t, fs[0], 1)
	timed(r, "example.com.")
	if got := calls(fs); got[0] != 1 {
		t.Fatalf("a has one trial query at a time, got %d", got[0])
	}
	time.Sleep(1200 * time.Millisecond) // the trial times out

	fs[0].set(answerOK, 0)
	endCooldown()
	timed(r, "example.com.")
	for end := time.Now().Add(2 * time.Second); srv.health.standing().failing && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if st := srv.health.standing(); st.failing {
		t.Fatal("a answered its trial, so it is healthy again")
	}
	if ok, trial := srv.health.take(time.Now()); !ok || trial {
		t.Errorf("a healthy server needs no trial: usable=%v trial=%v", ok, trial)
	}
}

// With every server down they are asked in turn, and no trial is left taken.
func TestAdaptive_AllDown(t *testing.T) {
	fs := []*fakeServer{newFake("a", failError, 0), newFake("b", answerOK, 0)}
	r := adaptiveResolver(time.Second, fs)
	for _, s := range r.ups[0].servers {
		markDown(s)
	}
	if res, _ := timed(r, "example.com."); res.Results[0].Client != "b" {
		t.Errorf("want b's answer, got %+v", res.Results[0])
	}
	for _, s := range r.ups[0].servers {
		s.health.mu.Lock()
		if s.health.trial {
			t.Errorf("%s: trial still taken", s.client)
		}
		s.health.mu.Unlock()
	}
}

// Many lookups at once while servers change: the race detector checks the
// shared state, and every lookup is answered.
func TestAdaptive_ConcurrentChanges(t *testing.T) {
	fs := []*fakeServer{newFake("a", answerOK, 0), newFake("b", answerOK, time.Millisecond), newFake("c", answerOK, 2*time.Millisecond)}
	r := multiResolver(2*time.Second, []string{config.StrategyAdaptive}, fs)
	var wg sync.WaitGroup
	for w := range 16 {
		wg.Go(func() {
			for i := range 50 {
				if w == 0 {
					// c always works.
					fs[i%2].set([]behaviour{answerOK, failError, answerFail}[i%3], time.Duration(i%4)*time.Millisecond)
				}
				if res := r.Resolve(context.Background(), aQuery("example.com.")); res.BestResponse == nil {
					t.Error("no answer")
				}
			}
		})
	}
	wg.Wait()
	if st := r.Stats()[0]; len(st.Servers) != 3 || st.Lookups != 16*50 || st.Answered != st.Lookups || st.Queries < st.Lookups {
		t.Errorf("statistics: %+v, want %d lookups, all answered", st, 16*50)
	}
}
