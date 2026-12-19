// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"hash/maphash"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// rateVerdict is what the rate limit says of one query.
type rateVerdict int

const (
	// rateAllow: within the limit, answer as usual.
	rateAllow rateVerdict = iota
	// rateDrop: over the limit on UDP; send nothing.
	rateDrop
	// rateTruncate: over the limit on UDP, and this query is the one in
	// udp_truncate_every that gets an empty truncated reply, so a real
	// client retries over TCP.
	rateTruncate
	// rateRefuse: over the limit on TCP, DoT or DoH; answer REFUSED.
	rateRefuse
)

const (
	// rateShards spreads the buckets over this many locks, so clients do
	// not wait on one another.
	rateShards = 256
	// rateMaxTracked is the most clients the limiter keeps a bucket for:
	// about 120 MB at the most (measured). Past it, new clients share one client's
	// quota per transport class, so a flood from spoofed sources cannot
	// grow memory without bound; known clients keep their own.
	rateMaxTracked = 1 << 20
	// rateSweepEvery is how often a shard drops the buckets of clients that
	// have been idle long enough to be full again (which is the state a new
	// bucket starts in, so forgetting them changes nothing).
	rateSweepEvery = 30 * time.Second
)

// rateLimiter is downstream.rate_limit: a token bucket per client, where a
// client is an address masked to ipv4_prefix or ipv6_prefix and UDP and
// the connection-based transports count apart. The two are kept apart so a
// client whose UDP address an attacker forges (and so drives over the
// limit) can still be answered over TCP, which cannot be forged.
type rateLimiter struct {
	client, overflow rateQuota
	v4bits, v6bits   int
	truncateEvery    uint32 // 0 = drop every UDP query over the limit
	exempt           config.PrefixSet

	// clock returns monotonic nanoseconds; tests replace it, and
	// maxTracked (rateMaxTracked).
	clock      func() int64
	maxTracked int64
	seed       maphash.Seed
	shards     [rateShards]rateShard
	tracked    atomic.Int64

	logger *logging.Logger
	over   rateNote
}

// rateQuota is the size and refill rate of a bucket.
type rateQuota struct {
	perNano, burst float64 // tokens per nanosecond; bucket size
}

// refilled returns the tokens b holds at now.
func (q rateQuota) refilled(b *rateBucket, now int64) float64 {
	return min(q.burst, b.tokens+float64(now-b.last)*q.perNano)
}

// rateKey holds no pointer (a netip.Addr does), so the garbage collector
// does not scan the buckets map, which may hold a million entries.
type rateKey struct {
	prefix [16]byte // the client address masked, as IPv6
	udp    bool
}

type rateShard struct {
	mu        sync.Mutex
	buckets   map[rateKey]rateBucket
	overflow  [2]rateBucket // [udp]: clients past maxTracked
	lastSweep int64
}

type rateBucket struct {
	tokens float64
	last   int64  // clock reading of the last refill
	over   uint32 // queries over the limit, for udp_truncate_every
}

// newRateLimiter builds the limiter from cfg, or returns nil when
// queries_per_second is 0 (no limit). A bad exempt list exempts nothing.
func newRateLimiter(cfg *config.Config, logger *logging.Logger) *rateLimiter {
	r := cfg.Downstream.RateLimit
	if r.QueriesPerSecond <= 0 {
		return nil
	}
	burst := r.Burst
	if burst <= 0 {
		burst = r.QueriesPerSecond
	}
	exempt, _ := config.ParsePrefixList(r.Exempt) // empty on error
	start := time.Now()
	perNano := float64(r.QueriesPerSecond) / float64(time.Second)
	l := &rateLimiter{
		client: rateQuota{perNano: perNano, burst: float64(burst)},
		// Past maxTracked, new clients share one client's quota, split
		// over the shards so they do not all wait on one lock.
		overflow:      rateQuota{perNano: perNano / rateShards, burst: max(float64(burst)/rateShards, 1)},
		v4bits:        prefixBits(r.IPv4Prefix, 32),
		v6bits:        prefixBits(r.IPv6Prefix, 128),
		truncateEvery: uint32(min(max(int64(r.UDPTruncateEvery), 0), math.MaxUint32)), //nolint:gosec // clamped
		exempt:        exempt,
		clock:         func() int64 { return int64(time.Since(start)) },
		maxTracked:    rateMaxTracked,
		seed:          maphash.MakeSeed(),
		logger:        logger,
	}
	for i := range l.shards {
		l.shards[i].buckets = make(map[rateKey]rateBucket)
	}
	return l
}

// prefixBits is a configured prefix length, or the full length when it is
// out of range (a Config built in code without one).
func prefixBits(bits, full int) int {
	if bits < 1 || bits > full {
		return full
	}
	return bits
}

// check counts one query from addr over UDP (udp) or a connection, and
// says what to do with it. An invalid addr is not limited: the listeners
// drop queries whose source they cannot read before they get here.
func (l *rateLimiter) check(addr netip.Addr, udp bool) rateVerdict {
	if l == nil || !addr.IsValid() || l.exempt.Contains(addr) {
		return rateAllow
	}
	key := rateKey{prefix: l.mask(addr).As16(), udp: udp}
	sh := &l.shards[maphash.Comparable(l.seed, key)%rateShards]
	now := l.clock()

	sh.mu.Lock()
	if now-sh.lastSweep >= int64(rateSweepEvery) {
		l.sweep(sh, now)
	}
	var v rateVerdict
	if b, ok := sh.buckets[key]; ok {
		v = l.take(&b, l.client, now, udp)
		sh.buckets[key] = b
	} else if l.tracked.Load() < l.maxTracked {
		b := rateBucket{tokens: l.client.burst, last: now}
		v = l.take(&b, l.client, now, udp)
		sh.buckets[key] = b
		l.tracked.Add(1)
	} else {
		v = l.take(&sh.overflow[boolIndex(udp)], l.overflow, now, udp)
	}
	sh.mu.Unlock()

	if v != rateAllow {
		if n, due := l.over.tick(); due && l.logger != nil {
			l.logger.Warnf("Rate limited %d quer(ies) over downstream.rate_limit in the last %s (last from: %s)", n, rateNoteEvery, addr)
		}
	}
	return v
}

func boolIndex(b bool) int {
	if b {
		return 1
	}
	return 0
}

// take refills b, a bucket of quota q, to now and spends a token from it.
func (l *rateLimiter) take(b *rateBucket, q rateQuota, now int64, udp bool) rateVerdict {
	if now > b.last {
		b.tokens, b.last = q.refilled(b, now), now
	}
	if b.tokens >= 1 {
		b.tokens--
		return rateAllow
	}
	if !udp {
		return rateRefuse
	}
	b.over++
	if l.truncateEvery > 0 && b.over%l.truncateEvery == 0 {
		return rateTruncate
	}
	return rateDrop
}

// sweep drops the buckets of sh that would be full again by now. The
// caller holds sh.mu.
func (l *rateLimiter) sweep(sh *rateShard, now int64) {
	sh.lastSweep = now
	for k, b := range sh.buckets {
		if l.client.refilled(&b, now) >= l.client.burst {
			delete(sh.buckets, k)
			l.tracked.Add(-1)
		}
	}
}

// mask returns addr cut to the configured prefix length of its family.
func (l *rateLimiter) mask(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	bits := l.v6bits
	if addr.Is4() {
		bits = l.v4bits
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return addr
	}
	return p.Addr()
}

// truncatedReply is the empty TC=1 reply to a UDP query over the rate
// limit: no larger than the query, so it reflects nothing toward a forged
// source, and a real client retries over TCP (RFC 1035 s4.2.1, RFC 7766).
func truncatedReply(query *dns.Msg) *dns.Msg {
	resp := errorReply(query, dns.RcodeSuccess)
	resp.Truncated = true
	resp.RecursionAvailable = true
	return resp
}
