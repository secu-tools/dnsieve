// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// accessList is access_control.allow: the client addresses DNSieve serves.
// A UDP query from any other address is dropped without a reply, and a TCP,
// DoT or DoH connection from one is closed at accept (connLimiter), so
// DNSieve cannot be used as an open resolver or a reflector.
type accessList struct {
	// allowAll is set only for a Config built in code with no allow list;
	// Validate refuses an empty list in a config file.
	allowAll bool
	set      config.PrefixSet
	refused  rateNote
}

// newAccessList builds the list from cfg. A list Validate would reject
// allows nothing: a bad entry never widens it.
func newAccessList(cfg *config.Config) *accessList {
	if len(cfg.AccessControl.Allow) == 0 {
		return &accessList{allowAll: true}
	}
	set, _ := config.ParsePrefixList(cfg.AccessControl.Allow) // empty on error
	return &accessList{set: set}
}

// allowed reports whether ip may use DNSieve.
func (a *accessList) allowed(ip netip.Addr) bool {
	return a == nil || a.allowAll || a.set.Contains(ip)
}

// noteRefused counts a refused client and logs the count at most every
// rateNoteEvery.
func (a *accessList) noteRefused(ip netip.Addr, logger *logging.Logger) {
	if n, ok := a.refused.tick(); ok && logger != nil {
		logger.Warnf("Refused %d client(s) outside access_control.allow in the last %s (last: %s)", n, rateNoteEvery, ip)
	}
}

// addrIP returns the unmapped IP of a TCP or UDP address; ok is false for
// any other kind.
func addrIP(addr net.Addr) (netip.Addr, bool) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap(), true
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// rateNote counts an event and says when to log it: at most once per
// rateNoteEvery, so a flood of events cannot flood the log.
type rateNote struct {
	count atomic.Int64
	last  atomic.Int64 // unix nanoseconds of the last log line
}

// rateNoteEvery is the most often a rateNote logs.
const rateNoteEvery = 10 * time.Second

// tick counts one event. When a log line is due it returns true and the
// events counted since the last one.
func (n *rateNote) tick() (int64, bool) {
	n.count.Add(1)
	now := time.Now().UnixNano()
	last := n.last.Load()
	if now-last < int64(rateNoteEvery) || !n.last.CompareAndSwap(last, now) {
		return 0, false
	}
	return n.count.Swap(0), true
}

// ipCounts counts something held per client address (connections, upstream
// lookups).
type ipCounts struct {
	mu sync.Mutex
	m  map[netip.Addr]int
}

// take counts one more for ip, unless ip already holds limit (0 = no limit).
func (c *ipCounts) take(ip netip.Addr, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit > 0 && c.m[ip] >= limit {
		return false
	}
	if c.m == nil {
		c.m = make(map[netip.Addr]int)
	}
	c.m[ip]++
	return true
}

// give returns one that take counted.
func (c *ipCounts) give(ip netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := c.m[ip] - 1; n > 0 {
		c.m[ip] = n
	} else {
		delete(c.m, ip)
	}
}

// get returns what ip holds now.
func (c *ipCounts) get(ip netip.Addr) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[ip]
}

// clients returns how many addresses hold something.
func (c *ipCounts) clients() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// connLimiter enforces access_control.allow and downstream.limits on the
// stream listeners (plain TCP, DoT and DoH). One limiter is shared by all of
// them, so max_connections counts every client connection together.
type connLimiter struct {
	acl      *accessList
	logger   *logging.Logger
	maxTotal int // 0 = no limit
	maxPerIP int // 0 = no limit

	total     atomic.Int64
	perIP     ipCounts
	overLimit rateNote
}

// fdReserve is the share of the file-descriptor limit, in percent, kept for
// everything other than client connections: upstream connections, log
// files, list files and the listening sockets themselves.
const fdReserve = 25

// connectionBudget returns the client connections a file-descriptor limit
// of fdLimit leaves room for, at least 1, or 0 for no limit (0). The math is
// done in 64 bits and the result clamped, so a huge or unlimited limit
// (RLIM_INFINITY) cannot overflow a 32-bit int.
func connectionBudget(fdLimit uint64) int {
	if fdLimit == 0 {
		return 0
	}
	fdLimit = min(fdLimit, math.MaxInt32)
	return max(int(fdLimit*(100-fdReserve)/100), 1) //nolint:gosec // at most MaxInt32
}

// newConnLimiter builds the limiter. maxTotal is max_connections lowered to
// fit the process file-descriptor limit (see fdConnectionBudget).
func newConnLimiter(cfg *config.Config, acl *accessList, logger *logging.Logger) *connLimiter {
	l := &connLimiter{
		acl:      acl,
		logger:   logger,
		maxTotal: cfg.Downstream.Limits.MaxConnections,
		maxPerIP: cfg.Downstream.Limits.MaxConnectionsPerIP,
	}
	if budget := fdConnectionBudget(); budget > 0 && (l.maxTotal == 0 || l.maxTotal > budget) {
		l.maxTotal = budget
	}
	return l
}

// take reserves a connection slot for ip; uncapped lifts the per-address
// cap (a trusted proxy on the DoH listener).
func (l *connLimiter) take(ip netip.Addr, uncapped bool) bool {
	if n := l.total.Add(1); l.maxTotal > 0 && n > int64(l.maxTotal) {
		l.total.Add(-1)
		return false
	}
	perIP := l.maxPerIP
	if uncapped {
		perIP = 0
	}
	if !l.perIP.take(ip, perIP) {
		l.total.Add(-1)
		return false
	}
	return true
}

// give returns the slot take reserved.
func (l *connLimiter) give(ip netip.Addr) {
	l.perIP.give(ip)
	l.total.Add(-1)
}

// wrap returns ln with the limiter applied to every accepted connection.
// Connections from proxies (downstream.doh.forwarded, given for the DoH
// listener; nil elsewhere) have no per-address cap, since every client of a
// reverse proxy arrives from its address.
func (l *connLimiter) wrap(ln net.Listener, proxies *forwarded) net.Listener {
	if l == nil {
		return ln
	}
	return &limitedListener{Listener: ln, l: l, proxies: proxies}
}

// limitedListener closes, right after accept, each connection from an
// address outside the allow list or over a connection limit.
type limitedListener struct {
	net.Listener
	l       *connLimiter
	proxies *forwarded
	// backoff is the pause after the last failed accept; only the one
	// goroutine accepting on this listener touches it.
	backoff time.Duration
}

// acceptBackoffMax is the longest pause after a failed accept.
const acceptBackoffMax = time.Second

func (ll *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := ll.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil, err
			}
			// Out of file descriptors and the like: pause before handing
			// the error back, since the DNS library retries at once and
			// would otherwise spin.
			ll.backoff = min(max(2*ll.backoff, 5*time.Millisecond), acceptBackoffMax)
			time.Sleep(ll.backoff)
			return nil, err
		}
		ll.backoff = 0
		ip, ok := addrIP(c.RemoteAddr())
		switch {
		case !ok:
			c.Close()
		case !ll.l.acl.allowed(ip):
			c.Close()
			ll.l.acl.noteRefused(ip, ll.l.logger)
		case !ll.l.take(ip, ll.proxies.trusts(ip)):
			c.Close()
			if n, due := ll.l.overLimit.tick(); due && ll.l.logger != nil {
				ll.l.logger.Warnf("Closed %d client connection(s) over downstream.limits in the last %s (last: %s)", n, rateNoteEvery, ip)
			}
		default:
			return &limitedConn{Conn: c, l: ll.l, ip: ip}, nil
		}
	}
}

// limitedConn gives its slot back when closed.
type limitedConn struct {
	net.Conn
	l      *connLimiter
	ip     netip.Addr
	closed atomic.Bool
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	if c.closed.CompareAndSwap(false, true) {
		c.l.give(c.ip)
	}
	return err
}
