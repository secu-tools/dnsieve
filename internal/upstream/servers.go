// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

import (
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
// the upstream's answer and each query costs one server query, not one per
// server. Which server is asked is the upstream's strategy:
//
//   - failover: the first healthy server in the listed order
//   - round_robin: the healthy servers in turn
//   - random: a healthy server picked uniformly at random
//   - fastest: every healthy server at once; the first usable answer wins
//
// Servers are tracked passively, from the queries they answer: there are
// no probe queries, which would spend the quota of a limited provider.
//
//   - A server that fails failThreshold times in a row (an error or no
//     reply by the deadline; an answer of any rcode is a working server) is
//     skipped for a cooldown that starts at minCooldown and doubles with
//     each further failure, up to maxCooldown. When it ends, one query at a
//     time tries the server again (a circuit breaker's half-open state);
//     an answer makes it healthy, a failure starts a longer cooldown. With
//     every server down, they are asked anyway: in strategy order, or with
//     fastest all at once.
//   - Each server's round-trip time is estimated as TCP does (RFC 6298):
//     SRTT and RTTVAR, smoothed by 1/8 and 1/4. A server that has not
//     answered within SRTT + 4*RTTVAR (the retransmission timeout, a high
//     percentile of its usual time) is hedged: the next server is asked
//     too, and whichever answers first wins ("The Tail at Scale", Dean and
//     Barroso, 2013). A slow server thus costs one extra query, rarely,
//     instead of the client's whole wait, and a silent one stops costing
//     anything once it is marked down.
//     With fastest, the hedge brings in the servers that are down when
//     every healthy one is slow.
//   - A server whose query fails, or whose answer is not usable (SERVFAIL
//     or another failure rcode), is followed by the next server at once.
//
// Queries that lost a race are not cancelled: they were sent already, so
// their answer costs nothing more, and it is what tells a slow server from
// a dead one. Their answer only updates the server's health and counters.

// Health tracking constants.
const (
	// failThreshold is how many failures in a row mark a server down.
	failThreshold = 2
	// minCooldown is how long a server is first skipped once down.
	minCooldown = 5 * time.Second
	// maxCooldown bounds the cooldown of a server that keeps failing.
	maxCooldown = 5 * time.Minute
	// initialRTO is the hedge delay of a server with no answer yet
	// (RFC 6298 s2.1: 1 second), bounded by hedgeLimit.
	initialRTO = time.Second
	// minHedge is the shortest hedge delay, so ordinary jitter on a fast
	// server does not trigger extra queries.
	minHedge = 50 * time.Millisecond
	// maxServers bounds the servers of one upstream: the per-lookup server
	// sets are bitmasks in a uint64.
	maxServers = 64
)

// server is one server of an upstream: its client, health and counters.
type server struct {
	client Client
	health health
	stats  serverCounters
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

// answered records a reply after rtt (RFC 6298 s2.2, s2.3).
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

// failed records a query that got no reply, at now.
func (h *health) failed(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.fails++
	h.trial = false
	if h.fails >= failThreshold {
		h.downUntil = now.Add(cooldown(h.fails))
	}
}

// cooldown is how long a server is skipped after its fails-th failure in a
// row: minCooldown, doubled for each failure past failThreshold.
func cooldown(fails int) time.Duration {
	d := minCooldown << min(fails-failThreshold, 10)
	return min(d, maxCooldown)
}

// hedgeAfter is how long to wait for the server before asking the next one:
// its retransmission timeout, between minHedge and limit.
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
	// next is the round_robin position.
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
// ready counts the usable ones. With every server down they are all asked
// anyway, so a recovered provider is found by real queries. trials lists
// the servers whose trial query this lookup took (see health.take). The
// result is only read: with every server usable, failover and fastest
// return the servers themselves.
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
	batch := 1
	if l.fastest {
		// Every usable server at once; with none usable, every server.
		batch = ready
		if ready == 0 {
			batch = len(order)
		}
	}
	for l.launched < batch {
		l.launch()
	}
	defer l.stopHedge()
	l.armHedge()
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

	// done is buffered for every server, so a query that lost never blocks.
	done     chan finished
	attempts []*Result // the finished queries
	answered uint64    // bit k: order[k] has finished

	// hedge runs for the server launched last. hedgeC is its channel while
	// it is armed, else nil. With fastest it brings in the servers that are
	// down when the usable ones are slow.
	hedge  *time.Timer
	hedgeC <-chan time.Time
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

// armHedge starts the hedge timer for the server launched last, unless every
// server has been launched.
func (l *serverLookup) armHedge() {
	l.hedgeC = nil
	if l.launched == len(l.order) {
		return
	}
	d := l.order[l.launched-1].health.hedgeAfter(l.r.timeout / 2)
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
			// With fastest, the last resort waits until every usable
			// server has failed.
			if l.more() && (!l.fastest || l.pending == 0) {
				l.launch()
				l.armHedge()
			}
		case <-l.hedgeC:
			l.hedgeC = nil
			if l.more() {
				l.logHedge()
				l.launch()
				l.armHedge()
			}
		}
	}
	return l.result(fallback)
}

// logHedge logs that the next server is asked because the last one is slow.
func (l *serverLookup) logHedge() {
	if log := l.r.logger; log.DebugEnabled() {
		log.Debugf("Upstream[%d] %s slow resolving %s; asking %s too", l.upstream, l.order[l.launched-1].client, l.qname, l.order[l.launched].client)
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
