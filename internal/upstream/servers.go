// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

import (
	"cmp"
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
)

// An upstream is one provider and one vote in the block consensus. It may
// be reached on several servers (config.UpstreamServer.Servers), all with
// the provider's filtering, so the first usable answer from any of them is
// the upstream's answer. Which servers are asked is the upstream's strategy
// (config.Strategy*).
//
// Queries that lost a race are not cancelled: their answer only updates the
// server's health and counters.

// Health tracking constants.
const (
	// failThreshold is how many failures in a row mark a server down.
	failThreshold = 2
	// minCooldown is how long a server is first skipped once down.
	minCooldown = 5 * time.Second
	// maxCooldown bounds the cooldown of a server that keeps failing.
	maxCooldown = 5 * time.Minute
	// initialRTO is used for a server with no answer yet.
	initialRTO = time.Second
	// minHedge is the shortest wait before the next server is asked too.
	minHedge = 50 * time.Millisecond
	// minScoreStep bounds a score change from below.
	minScoreStep = 50 * time.Millisecond
	// compareEvery and compareRun set when adaptive compares servers.
	compareEvery = 40
	compareRun   = 2
	// maxServers bounds the servers of one upstream: the per-lookup server
	// sets are bitmasks in a uint64.
	maxServers = 64
)

// server is one server of an upstream: its client, health and counters.
type server struct {
	client Client
	health health
	stats  queryCounters
}

// health is a server's passive health state.
type health struct {
	mu        sync.Mutex
	srtt      time.Duration
	rttvar    time.Duration
	sampled   bool
	fails     int
	downUntil time.Time
	// trial is set while a query tests a server whose cooldown ended.
	trial bool
	// score is what adaptive orders servers by, once rated is set.
	score time.Duration
	rated bool
}

// take reports whether the server may be asked at now: it is healthy, or
// its cooldown has ended and no other query is trying it. In the second
// case the caller now holds the trial (trial is true) and must ask the
// server or give the trial back with release.
func (h *health) take(now time.Time) (usable, trial bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fails < failThreshold {
		return true, false
	}
	if h.trial || now.Before(h.downUntil) {
		return false, false
	}
	h.trial = true
	return true, true
}

// release gives back a trial taken with take and not used.
func (h *health) release() {
	h.mu.Lock()
	h.trial = false
	h.mu.Unlock()
}

// started records that a query is sent to the server; for a server that is
// down this is its trial query.
func (h *health) started() {
	h.mu.Lock()
	if h.fails >= failThreshold {
		h.trial = true
	}
	h.mu.Unlock()
}

// answered records a reply after rtt.
func (h *health) answered(rtt time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.sampled {
		h.srtt, h.rttvar, h.sampled = rtt, rtt/2, true
	} else {
		d := h.srtt - rtt
		if d < 0 {
			d = -d
		}
		h.rttvar = (3*h.rttvar + d) / 4
		h.srtt = (7*h.srtt + rtt) / 8
	}
	h.fails, h.trial, h.downUntil = 0, false, time.Time{}
}

// rate updates the server's score with a reply after rtt.
func (h *health) rate(rtt time.Duration, usable bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case !h.rated:
		h.score, h.rated = rtt, true
		if !usable {
			h.score += minScoreStep
		}
	case !usable:
		h.penalize()
	case rtt > h.score:
		h.score += min(rtt-h.score, h.scoreStep()) / 8
	default:
		h.score -= (h.score - rtt) / 4
	}
}

// scoreStep bounds one score change.
func (h *health) scoreStep() time.Duration { return max(h.score, minScoreStep) }

// penalize counts a failure against the score. The caller holds h.mu.
func (h *health) penalize() {
	h.score = min(h.score+h.scoreStep()/8, maxCooldown)
}

// standing is what adaptive orders servers by.
type standing struct {
	failing bool // the last query failed
	rated   bool
	score   time.Duration
}

func (h *health) standing() standing {
	h.mu.Lock()
	defer h.mu.Unlock()
	return standing{failing: h.fails > 0, rated: h.rated, score: h.score}
}

// compare orders the server to ask first before the others.
func (a standing) compare(b standing) int {
	return cmp.Or(
		falseFirst(a.failing, b.failing),
		falseFirst(!a.rated, !b.rated),
		cmp.Compare(a.score, b.score),
	)
}

// falseFirst compares two bools, false before true.
func falseFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// failed records a query that got no reply, at now.
func (h *health) failed(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.rated {
		h.penalize()
	}
	h.fails++
	h.trial = false
	if h.fails >= failThreshold {
		h.downUntil = now.Add(cooldown(h.fails))
	}
}

// cooldown is how long a server is skipped after its fails-th failure in a
// row.
func cooldown(fails int) time.Duration {
	d := minCooldown << min(fails-failThreshold, 10)
	return min(d, maxCooldown)
}

// hedgeAfter is how long to wait for the server before asking the next one.
func (h *health) hedgeAfter(limit time.Duration) time.Duration {
	h.mu.Lock()
	rto := initialRTO
	if h.sampled {
		rto = h.srtt + 4*h.rttvar
	}
	h.mu.Unlock()
	return max(min(rto, limit), min(minHedge, limit))
}

// upstreamSet is one upstream: its options and servers.
type upstreamSet struct {
	opts    UpstreamOptions
	servers []*server
	stats   queryCounters // of the lookups; each server has its own
	// next counts lookups: the round_robin position, and when adaptive
	// compares servers.
	next atomic.Uint64
}

// perFanOut is how many server queries one fan-out sends to the upstream
// when every server is healthy: all of them for fastest, else one.
func (u *upstreamSet) perFanOut() int {
	if u.opts.Strategy == config.StrategyFastest {
		return len(u.servers)
	}
	return 1
}

// order returns the upstream's servers in the order to ask them at now: the
// usable ones, ordered by the strategy, then the rest, in the listed order.
// ready counts the usable ones. trials lists the servers whose trial query
// this lookup took (see health.take). The result is only read: with every
// server usable, failover and fastest return the servers themselves.
func (u *upstreamSet) order(now time.Time) (order []*server, ready int, trials []*server) {
	n := len(u.servers)
	var down uint64 // bit k: server k is not usable (see maxServers)
	for k, s := range u.servers {
		ok, trial := s.health.take(now)
		if !ok {
			down |= 1 << k
		}
		if trial {
			trials = append(trials, s)
		}
	}
	st := u.opts.Strategy
	if down == 0 && (st == config.StrategyFailover || st == config.StrategyFastest) {
		return u.servers, n, trials
	}
	start := 0
	if st == config.StrategyRoundRobin {
		start = int((u.next.Add(1) - 1) % uint64(n))
	}
	order = make([]*server, 0, n)
	for k := range n {
		if idx := (start + k) % n; down&(1<<idx) == 0 {
			order = append(order, u.servers[idx])
		}
	}
	ready = len(order)
	if st == config.StrategyRandom {
		rand.Shuffle(ready, func(a, b int) { order[a], order[b] = order[b], order[a] })
	}
	for k, s := range u.servers {
		if down&(1<<k) != 0 {
			order = append(order, s)
		}
	}
	return order, ready, trials
}

// rank sorts usable, the servers an adaptive lookup may ask, best first, and
// returns how many of those after the first to ask along with it.
func (u *upstreamSet) rank(usable, trials []*server) (compare int) {
	if len(usable) < 2 {
		return 0
	}
	type ranked struct {
		s *server
		standing
	}
	rs := make([]ranked, len(usable))
	for k, s := range usable {
		rs[k] = ranked{s, s.health.standing()}
	}
	slices.SortStableFunc(rs, func(a, b ranked) int { return a.compare(b.standing) })

	var turn *server
	if c := u.next.Add(1) - 1; c%compareEvery >= compareEvery-compareRun {
		n := uint64(len(u.servers))
		for k := range n {
			s := u.servers[(c/compareEvery+k)%n]
			if s != rs[0].s && slices.Contains(usable, s) {
				turn = s
				break
			}
		}
	}
	learn := func(r ranked) bool { return !r.rated || r.s == turn || slices.Contains(trials, r.s) }

	out := usable[:0]
	out = append(out, rs[0].s)
	for _, r := range rs[1:] {
		if learn(r) {
			out = append(out, r.s)
		}
	}
	compare = len(out) - 1
	for _, r := range rs[1:] {
		if !learn(r) {
			out = append(out, r.s)
		}
	}
	return compare
}

// ask queries upstream i on its servers, as its strategy says, and returns
// the upstream's result: the first usable reply (Result.OK), or else the
// most useful failure. Every query ends by ctx's deadline.
func (r *Resolver) ask(ctx context.Context, i int, query *dns.Msg, qname string) *Result {
	u := r.ups[i]
	if len(u.servers) == 1 {
		return r.attempt(ctx, i, u.servers[0], query, qname)
	}

	start := time.Now()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = start.Add(r.timeout)
	}
	order, ready, trials := u.order(start)
	l := &serverLookup{
		r: r, upstream: i, query: query, qname: qname,
		start: start, deadline: deadline,
		order:    order,
		fastest:  u.opts.Strategy == config.StrategyFastest,
		done:     make(chan finished, len(order)),
		attempts: make([]*Result, 0, len(order)),
	}
	if trials != nil {
		defer l.releaseUnused(trials)
	}
	batch, first := 1, 0
	if u.opts.Strategy == config.StrategyAdaptive {
		l.compare = u.rank(order[:ready], trials)
		batch += l.compare
	}
	if l.fastest {
		// Every usable server at once; with none usable, every server.
		batch = ready
		if ready == 0 {
			batch = len(order)
		}
		first = batch - 1
	}
	for l.launched < batch {
		l.launch()
	}
	defer l.stopHedge()
	l.armHedge(order[first])
	return l.wait()
}

// serverLookup is one query to an upstream with several servers. Only the
// goroutine running ask touches it: the server queries report on done.
type serverLookup struct {
	r        *Resolver
	upstream int // index in r.ups
	query    *dns.Msg
	qname    string
	start    time.Time
	deadline time.Time

	// order is the servers in the order to ask them; the first launched of
	// them have been asked, and pending of those have not finished.
	order             []*server
	fastest           bool
	launched, pending int
	// compare counts the servers after the first that adaptive asked along
	// with it (see rank).
	compare int

	// done is buffered for every server, so a query that lost never blocks.
	done     chan finished
	attempts []*Result // the finished queries
	answered uint64    // bit k: order[k] has finished

	// hedge is the timer that brings in the next server. hedgeC is its channel
	// while it is armed, else nil.
	hedge  *time.Timer
	hedgeC <-chan time.Time
	hedged *server
}

// finished is the result of the query to the server at index k of the order.
type finished struct {
	k   int
	res *Result
}

// launch asks the next server. Its query is not cancelled when another
// server answers first (see the top of this file), so it runs on its own
// context with the lookup's deadline.
func (l *serverLookup) launch() {
	k := l.launched
	l.launched++
	l.pending++
	go func() {
		actx, cancel := context.WithDeadline(context.Background(), l.deadline)
		defer cancel()
		l.done <- finished{k, l.r.attempt(actx, l.upstream, l.order[k], l.query, l.qname)}
	}()
}

// armHedge starts the hedge timer for server s, unless every server has been
// launched.
func (l *serverLookup) armHedge(s *server) {
	l.hedgeC = nil
	if l.launched == len(l.order) {
		return
	}
	l.hedged = s
	d := s.health.hedgeAfter(l.r.timeout / 2)
	if l.hedge == nil {
		l.hedge = time.NewTimer(d)
	} else {
		l.hedge.Reset(d)
	}
	l.hedgeC = l.hedge.C
}

// stopHedge stops the hedge timer, if one was started.
func (l *serverLookup) stopHedge() {
	if l.hedge != nil {
		l.hedge.Stop()
	}
}

// releaseUnused gives back the trials of the servers this lookup did not ask.
func (l *serverLookup) releaseUnused(trials []*server) {
	for _, s := range l.order[l.launched:] {
		if slices.Contains(trials, s) {
			s.health.release()
		}
	}
}

// more reports whether another server can still be asked.
func (l *serverLookup) more() bool {
	return l.launched < len(l.order) && time.Now().Before(l.deadline)
}

// wait returns the first usable reply, asking further servers as queries
// fail or are slow, or the most useful failure once every query has ended.
func (l *serverLookup) wait() *Result {
	var fallback *Result
	for l.pending > 0 {
		select {
		case f := <-l.done:
			l.pending--
			l.answered |= 1 << f.k
			l.attempts = append(l.attempts, f.res)
			if f.res.OK() {
				return l.result(f.res)
			}
			fallback = betterFailure(fallback, f.res)
			// An extra server needs no replacement while others are asked.
			extra := l.fastest || f.k > 0 && f.k <= l.compare
			if l.more() && (!extra || l.pending == 0) {
				l.launch()
				l.armHedge(l.order[l.launched-1])
			}
		case <-l.hedgeC:
			l.hedgeC = nil
			if l.more() {
				l.logHedge()
				l.launch()
				l.armHedge(l.order[l.launched-1])
			}
		}
	}
	return l.result(fallback)
}

// logHedge logs that the next server is asked because the hedged one is slow.
func (l *serverLookup) logHedge() {
	if log := l.r.logger; log.DebugEnabled() {
		log.Debugf("Upstream[%d] %s slow resolving %s; asking %s too", l.upstream, l.hedged.client, l.qname, l.order[l.launched].client)
	}
}

// betterFailure returns the more useful of two failed results: a reply
// (SERVFAIL and the like, which the client can be given) over an error,
// else the first.
func betterFailure(a, b *Result) *Result {
	if a == nil || (a.Msg == nil && b.Msg != nil) {
		return b
	}
	return a
}

// result completes res, the answer chosen for the upstream: its duration,
// the queries that had finished, and the servers still being asked.
func (l *serverLookup) result(res *Result) *Result {
	out := *res
	out.DurationMS = time.Since(l.start).Milliseconds()
	out.Attempts = l.attempts
	for k, s := range l.order[:l.launched] {
		if l.answered&(1<<k) == 0 {
			out.Pending = append(out.Pending, ServerRef{Address: s.client.String(), Protocol: clientProtocol(s.client)})
		}
	}
	return &out
}
