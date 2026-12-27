// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// Connection-pool tuning for DoT. RFC 7858 Section 3.4: clients SHOULD reuse
// one TLS connection for many queries, and RFC 7766 Section 6.2.1.1: they
// SHOULD pipeline them. A fresh connection costs a TCP plus a full TLS
// handshake -- several kilobytes, mostly certificate chain -- to carry a
// sub-200-byte DNS message.
const (
	// defaultMaxIdleConns caps the connections kept per upstream. Each carries
	// up to maxPipelined queries at once, so the default covers bursts of
	// several thousand concurrent queries before any connection is shared
	// beyond that. Overridden by upstream_settings.max_idle_conns; see
	// SetMaxIdleConns.
	defaultMaxIdleConns = config.DefaultMaxIdleConns

	// maxPipelined is how many queries one connection carries at once before
	// another connection is opened (RFC 7766 Section 6.2.1.1). Servers may
	// answer pipelined queries in any order; replies are matched by ID.
	maxPipelined = 32

	// defaultIdleTimeout bounds how long an unused connection stays open.
	// Measured idle lifetime before the peer closes: Cloudflare about 30s,
	// Quad9 about 15s, and neither advertises an edns-tcp-keepalive timeout
	// to negotiate against. Keeping a connection longer than the peer holds
	// the socket only hands the next query a dead connection.
	defaultIdleTimeout = 30 * time.Second
)

// configuredMaxIdle overrides defaultMaxIdleConns when positive. It is set
// once from the configuration during startup, before any upstream client is
// built, and read whenever a client creates its pool. Stored atomically so a
// late reader can never observe a torn value.
var configuredMaxIdle atomic.Int32

// SetMaxIdleConns sets the per-upstream connection cap for clients created
// afterwards. A value of zero or less keeps defaultMaxIdleConns. Call it
// before constructing any upstream client; existing pools keep the size they
// were built with.
func SetMaxIdleConns(n int) {
	if n <= 0 {
		configuredMaxIdle.Store(0)
		return
	}
	configuredMaxIdle.Store(int32(n))
}

// effectiveMaxIdleConns is the cap new pools should use.
func effectiveMaxIdleConns() int {
	if n := configuredMaxIdle.Load(); n > 0 {
		return int(n)
	}
	return defaultMaxIdleConns
}

var (
	errPoolClosed   = errors.New("connection pool closed")
	errConnClosed   = errors.New("connection closed")
	errUnexpectedID = errors.New("reply with an ID no query is waiting for")
	errNotResponse  = errors.New("response bit is not set")
	errSilentConn   = errors.New("no reply on the connection within the query timeout")
)

// dialFunc opens a new connection to addr.
type dialFunc func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)

// dotResult is what a waiter receives: a reply or an error.
type dotResult struct {
	msg *dns.Msg
	err error
}

// dotConn is one pipelined connection. Many queries share it: each registers
// a waiter under a wire ID unique on this connection, and the connection's
// reader goroutine hands every reply to the waiter registered for its ID.
//
// All fields except conn and writeMu are guarded by the owning pool's mu.
type dotConn struct {
	conn    net.Conn      // nil until ready is closed and dialErr is nil
	ready   chan struct{} // closed once the dial finished
	dialErr error         // set before ready is closed

	writeMu sync.Mutex // serializes frames written to conn

	pending   map[uint16]chan dotResult // waiters by wire ID
	abandoned map[uint16]struct{}       // IDs whose waiter gave up (timeout or cancel)
	inflight  int                       // queries holding this connection, dial included
	idleSince time.Time                 // when inflight last dropped to 0
	lastRead  time.Time                 // when the last reply arrived
	dead      bool                      // failed or closed; never handed out again
	retired   bool                      // close once inflight drops to 0
}

// dotPool holds the pipelined connections to one upstream. It owns the
// address they point at, so a re-resolution to a new IP retires the old
// connections.
//
// Safe for concurrent use. The zero value is not usable; call newDotPool.
type dotPool struct {
	mu     sync.Mutex
	conns  []*dotConn // live connections, oldest first
	addr   string
	closed bool

	maxConns    int
	idleTimeout time.Duration
	dial        dialFunc

	// reaper closes connections once they have been idle for idleTimeout. One
	// timer serves the whole pool: it is armed for the next idle connection's
	// expiry and re-armed when it fires. reaperArmed is guarded by mu.
	reaper      *time.Timer
	reaperArmed bool

	// Counters for tests and diagnostics; accessed without holding mu.
	dials  atomic.Int64
	reuses atomic.Int64
}

// newDotPool creates a pool. maxConns and idleTimeout must be positive.
func newDotPool(maxConns int, idleTimeout time.Duration, dial dialFunc) *dotPool {
	return &dotPool{maxConns: maxConns, idleTimeout: idleTimeout, dial: dial}
}

// exchange sends msg to addr over a pooled connection and waits for its reply,
// up to timeout. The reply carries msg's ID. retryable reports a failure of
// the connection rather than of this query, after which one attempt on another
// connection may succeed.
func (p *dotPool) exchange(ctx context.Context, addr string, msg *dns.Msg, timeout time.Duration) (resp *dns.Msg, retryable bool, err error) {
	c, err := p.acquire(addr, timeout)
	if err != nil {
		return nil, false, err
	}
	defer p.release(c)

	select {
	case <-c.ready:
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	if c.dialErr != nil {
		return nil, false, c.dialErr
	}
	return p.roundTrip(ctx, c, msg, timeout)
}

// acquire picks a connection with room for one more query, or starts dialling
// a new one when none has room and the pool is below its cap. The most
// recently opened connection with room is preferred, so traffic concentrates
// on few connections and the rest go idle and are reaped.
func (p *dotPool) acquire(addr string, timeout time.Duration) (*dotConn, error) {
	var toClose []*dotConn

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errPoolClosed
	}
	if p.addr != addr {
		// The upstream moved: the existing connections point at the previous
		// peer. Let their in-flight queries finish, then close them.
		for _, c := range p.conns {
			if c.retireLocked() {
				toClose = append(toClose, c)
			}
		}
		p.conns, p.addr = nil, addr
	}

	now := time.Now()
	var pick, leastLoaded *dotConn
	live := p.conns[:0]
	for _, c := range p.conns {
		if c.inflight == 0 && !c.idleSince.IsZero() && now.Sub(c.idleSince) >= p.idleTimeout {
			// Expired while idle: the reaper is merely late.
			c.dead = true
			toClose = append(toClose, c)
			continue
		}
		live = append(live, c)
	}
	clear(p.conns[len(live):])
	p.conns = live
	for i := len(p.conns) - 1; i >= 0; i-- {
		c := p.conns[i]
		if c.inflight < maxPipelined {
			pick = c
			break
		}
		if leastLoaded == nil || c.inflight < leastLoaded.inflight {
			leastLoaded = c
		}
	}

	var dialNew *dotConn
	switch {
	case pick != nil:
		p.reuses.Add(1)
	case len(p.conns) < p.maxConns:
		dialNew = &dotConn{
			ready:     make(chan struct{}),
			pending:   make(map[uint16]chan dotResult),
			abandoned: make(map[uint16]struct{}),
		}
		p.conns = append(p.conns, dialNew)
		pick = dialNew
		p.dials.Add(1)
	default:
		// Every connection is full and the cap is reached: share the least
		// loaded one beyond maxPipelined rather than fail the query.
		pick = leastLoaded
		p.reuses.Add(1)
	}
	pick.inflight++
	p.mu.Unlock()

	closeConns(toClose)
	if dialNew != nil {
		go p.connect(dialNew, addr, timeout)
	}
	return pick, nil
}

// connect dials c and starts its reader. It runs on its own goroutine with a
// context detached from the query that triggered it, because other queries
// may already be waiting for the same connection.
func (p *dotPool) connect(c *dotConn, addr string, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	conn, err := p.dial(ctx, addr, timeout)
	cancel()

	p.mu.Lock()
	switch {
	case err != nil:
		c.dialErr = err
		c.dead = true
		p.removeLocked(c)
	case c.dead || c.retired && c.inflight == 0:
		// The pool was closed or the connection retired while dialling.
		c.dialErr = errConnClosed
		c.dead = true
		p.mu.Unlock()
		conn.Close()
		close(c.ready)
		return
	default:
		c.conn = conn
	}
	p.mu.Unlock()
	close(c.ready)

	if err == nil {
		go p.readLoop(c)
	}
}

// release returns a query's hold on c. The last holder of a retired or dead
// connection closes it; an idle live connection arms the reaper.
func (p *dotPool) release(c *dotConn) {
	var closeNow bool
	p.mu.Lock()
	c.inflight--
	if c.inflight == 0 {
		switch {
		case c.dead:
		case c.retired:
			c.dead = true
			closeNow = true
		default:
			c.idleSince = time.Now()
			if !p.reaperArmed {
				p.armReaperLocked(p.idleTimeout)
			}
		}
	}
	p.mu.Unlock()
	if closeNow {
		closeConns([]*dotConn{c})
	}
}

// roundTrip writes msg on c and waits for the matching reply.
func (p *dotPool) roundTrip(ctx context.Context, c *dotConn, msg *dns.Msg, timeout time.Duration) (*dns.Msg, bool, error) {
	// Pack a private copy: the caller's message may be shared, and the wire ID
	// may differ from msg.ID when that ID is already in flight on c.
	q := msg.Copy()
	q.Data = nil

	ch := make(chan dotResult, 1)
	p.mu.Lock()
	if c.dead {
		p.mu.Unlock()
		return nil, true, errConnClosed
	}
	id := msg.ID
	for {
		_, busy := c.pending[id]
		_, late := c.abandoned[id]
		if !busy && !late {
			break
		}
		id = dns.ID()
	}
	c.pending[id] = ch
	p.mu.Unlock()

	q.ID = id
	if err := q.Pack(); err != nil {
		p.forget(c, id, false)
		return nil, false, fmt.Errorf("pack DNS query: %w", err)
	}
	if n := len(dnsmsg.Wire(q)); n > 0xFFFF {
		p.forget(c, id, false)
		return nil, false, fmt.Errorf("DNS query of %d bytes exceeds the TCP length prefix", n)
	}
	// Pack puts the RFC 7766 length prefix in front, so Data is the frame.
	frame := q.Data

	sent := time.Now()
	c.writeMu.Lock()
	err := c.conn.SetWriteDeadline(sent.Add(timeout))
	if err == nil {
		_, err = c.conn.Write(frame)
	}
	c.writeMu.Unlock()
	if err != nil {
		// A partial frame desynchronizes the stream for every other query.
		p.fail(c, err)
		return nil, true, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.retryable(), res.err
		}
		res.msg.ID = msg.ID
		return res.msg, false, nil
	case <-ctx.Done():
		p.forget(c, id, true)
		return nil, false, ctx.Err()
	case <-timer.C:
		// A connection that delivered nothing at all since this query was
		// written is presumed dead (a half-open socket, for example), so the
		// queries behind this one fail over now rather than time out too.
		p.mu.Lock()
		silent := c.lastRead.Before(sent)
		p.mu.Unlock()
		p.forget(c, id, true)
		if silent {
			p.fail(c, errSilentConn)
		}
		return nil, false, context.DeadlineExceeded
	}
}

// retryable reports whether a result's error is a connection failure.
func (r dotResult) retryable() bool {
	return !errors.Is(r.err, errNotResponse)
}

// forget drops the waiter for id. When abandon is set the reply may still
// arrive and is then discarded quietly instead of being treated as a reply
// nobody asked for.
func (p *dotPool) forget(c *dotConn, id uint16, abandon bool) {
	p.mu.Lock()
	delete(c.pending, id)
	if abandon && !c.dead {
		c.abandoned[id] = struct{}{}
		if len(c.abandoned) > 2*maxPipelined {
			// Too many replies never came back: stop using this connection.
			c.retireLocked()
			p.removeLocked(c)
		}
	}
	p.mu.Unlock()
}

// readLoop reads length-prefixed replies (RFC 7766 Section 8) from c and hands
// each to the waiter registered for its ID until the connection fails.
func (p *dotPool) readLoop(c *dotConn) {
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
			p.fail(c, err)
			return
		}
		// The frame as the library keeps a message: length prefix, then body.
		frame := make([]byte, dns.MsgPrefixSize+int(binary.BigEndian.Uint16(hdr[:])))
		copy(frame, hdr[:])
		body := frame[dns.MsgPrefixSize:]
		if _, err := io.ReadFull(c.conn, body); err != nil {
			p.fail(c, err)
			return
		}
		if len(body) < 2 {
			p.fail(c, fmt.Errorf("short DNS reply of %d bytes", len(body)))
			return
		}
		id := binary.BigEndian.Uint16(body)

		p.mu.Lock()
		c.lastRead = time.Now()
		ch, ok := c.pending[id]
		if ok {
			delete(c.pending, id)
		} else if _, late := c.abandoned[id]; late {
			delete(c.abandoned, id)
			p.mu.Unlock()
			continue
		}
		p.mu.Unlock()
		if !ok {
			// Not a reply to anything sent on this connection: the stream
			// can no longer be trusted to pair replies with queries.
			p.fail(c, errUnexpectedID)
			return
		}

		m := new(dns.Msg)
		m.Data = frame
		switch err := m.Unpack(); {
		case err != nil:
			// The frame was intact, so other queries are unaffected.
			ch <- dotResult{err: fmt.Errorf("unpack DNS reply: %w", err)}
		case !m.Response:
			ch <- dotResult{err: errNotResponse}
		default:
			ch <- dotResult{msg: m}
		}
	}
}

// fail marks c dead, removes it from the pool, closes it and fails every query
// waiting on it with err. Safe to call more than once.
func (p *dotPool) fail(c *dotConn, err error) {
	p.mu.Lock()
	if c.dead {
		p.mu.Unlock()
		return
	}
	c.dead = true
	waiters := c.pending
	c.pending = map[uint16]chan dotResult{}
	p.removeLocked(c)
	p.mu.Unlock()

	if c.conn != nil {
		c.conn.Close()
	}
	for _, ch := range waiters {
		ch <- dotResult{err: err}
	}
}

// retireLocked stops c from taking new queries and reports whether it can be
// closed right away (nothing in flight). Must be called with p.mu held.
func (c *dotConn) retireLocked() bool {
	c.retired = true
	if c.inflight == 0 && !c.dead {
		c.dead = true
		return true
	}
	return false
}

// removeLocked drops c from the live list. Must be called with p.mu held.
func (p *dotPool) removeLocked(c *dotConn) {
	for i, x := range p.conns {
		if x == c {
			p.conns = append(p.conns[:i], p.conns[i+1:]...)
			return
		}
	}
}

// armReaperLocked schedules reapIdle after d. Must be called with p.mu held.
func (p *dotPool) armReaperLocked(d time.Duration) {
	if p.reaper == nil {
		p.reaper = time.AfterFunc(d, p.reapIdle)
	} else {
		p.reaper.Reset(d)
	}
	p.reaperArmed = true
}

// reapIdle closes every connection idle for idleTimeout or longer, then
// re-arms the reaper for the next idle connection's expiry. The reaper is what
// makes idleTimeout a bound rather than a filter: a pool that stops receiving
// traffic -- including one whose owner was dropped without close() -- would
// otherwise hold its sockets until process exit.
func (p *dotPool) reapIdle() {
	var expired []*dotConn
	p.mu.Lock()
	now := time.Now()
	var next time.Duration
	live := p.conns[:0]
	for _, c := range p.conns {
		if c.inflight == 0 && !c.idleSince.IsZero() {
			if left := p.idleTimeout - now.Sub(c.idleSince); left <= 0 {
				c.dead = true
				expired = append(expired, c)
				continue
			} else if next == 0 || left < next {
				next = left
			}
		}
		live = append(live, c)
	}
	clear(p.conns[len(live):])
	p.conns = live
	if next > 0 {
		p.armReaperLocked(next)
	} else {
		p.reaperArmed = false
	}
	p.mu.Unlock()

	closeConns(expired)
}

// idleLen reports how many open connections have no query in flight.
func (p *dotPool) idleLen() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.conns {
		if c.inflight == 0 && c.conn != nil {
			n++
		}
	}
	return n
}

// liveLen reports how many connections the pool holds, busy or idle.
func (p *dotPool) liveLen() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

// stats reports how many connections were dialled and how many queries went
// out on a connection that already existed.
func (p *dotPool) stats() (dials, reuses int64) {
	return p.dials.Load(), p.reuses.Load()
}

// close closes idle connections, retires the busy ones (they close when their
// last query finishes) and prevents further use. Safe to call twice.
func (p *dotPool) close() {
	var toClose []*dotConn
	p.mu.Lock()
	p.closed = true
	for _, c := range p.conns {
		if c.retireLocked() {
			toClose = append(toClose, c)
		}
	}
	p.conns = nil
	if p.reaper != nil {
		p.reaper.Stop()
	}
	p.reaperArmed = false
	p.mu.Unlock()

	closeConns(toClose)
}

// closeConns closes each connection that finished dialling. Its reader then
// fails any query still waiting on it.
func closeConns(conns []*dotConn) {
	for _, c := range conns {
		if c.conn != nil {
			c.conn.Close()
		}
	}
}
