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
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

const testAddr = "10.0.0.1:853"

// fakeUpstream is an in-process DNS-over-stream server reached through
// net.Pipe. Each test decides how it answers.
type fakeUpstream struct {
	// answer handles one connection's queries. It receives each query in
	// arrival order and calls reply (safe for concurrent use) to send frames.
	answer func(conn int, queries <-chan *dns.Msg, reply func(*dns.Msg), closeConn func())

	mu     sync.Mutex
	conns  []net.Conn // server ends, in dial order
	dialed atomic.Int32
}

func (f *fakeUpstream) dial(_ context.Context, _ string, _ time.Duration) (net.Conn, error) {
	client, server := net.Pipe()
	f.mu.Lock()
	f.conns = append(f.conns, server)
	n := len(f.conns)
	f.mu.Unlock()
	f.dialed.Add(1)

	queries := make(chan *dns.Msg, 64)
	var writeMu sync.Mutex
	reply := func(m *dns.Msg) {
		if err := m.Pack(); err != nil {
			panic(err)
		}
		frame := make([]byte, 2+len(m.Data))
		binary.BigEndian.PutUint16(frame, uint16(len(m.Data)))
		copy(frame[2:], m.Data)
		writeMu.Lock()
		server.Write(frame) //nolint:errcheck // a closed pipe is a test outcome
		writeMu.Unlock()
	}
	go func() {
		defer close(queries)
		var hdr [2]byte
		for {
			if _, err := io.ReadFull(server, hdr[:]); err != nil {
				return
			}
			body := make([]byte, binary.BigEndian.Uint16(hdr[:]))
			if _, err := io.ReadFull(server, body); err != nil {
				return
			}
			q := new(dns.Msg)
			q.Data = body
			if err := q.Unpack(); err != nil {
				return
			}
			queries <- q
		}
	}()
	go f.answer(n, queries, reply, func() { server.Close() })
	return client, nil
}

// answerFor builds a reply whose A record encodes the question name, so a test
// can tell which query a reply belongs to.
func answerFor(q *dns.Msg) *dns.Msg {
	r := new(dns.Msg)
	r.ID = q.ID
	r.Response = true
	r.Question = q.Question
	name := q.Question[0].Header().Name
	r.Answer = []dns.RR{&dns.A{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60},
		A:   rdata.A{Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(len(name))})},
	}}
	return r
}

// answerAfter answers every query concurrently after delay.
func answerAfter(delay time.Duration) func(int, <-chan *dns.Msg, func(*dns.Msg), func()) {
	return func(_ int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		for q := range qs {
			go func() {
				time.Sleep(delay)
				reply(answerFor(q))
			}()
		}
	}
}

func newTestDotPool(f *fakeUpstream, maxConns int, idle time.Duration) *dotPool {
	return newDotPool(maxConns, idle, f.dial)
}

func q(name string) *dns.Msg {
	m := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA)
	m.ID = dns.ID()
	return m
}

// checkAnswer asserts resp is the reply to query.
func checkAnswer(t *testing.T, query, resp *dns.Msg) {
	t.Helper()
	if resp == nil {
		t.Fatalf("%s: nil reply", query.Question[0].Header().Name)
	}
	if resp.ID != query.ID {
		t.Errorf("%s: reply ID %d, want the query's %d", query.Question[0].Header().Name, resp.ID, query.ID)
	}
	want := query.Question[0].Header().Name
	if got := resp.Question[0].Header().Name; got != want {
		t.Errorf("reply for %q delivered to the query for %q", got, want)
	}
}

// TestDotPool_PipelinesConcurrentBurst is the point of pipelining: a burst of
// concurrent queries shares connections instead of opening one each. 64
// concurrent queries need exactly two connections (32 per connection), where
// the exclusive pool opened 64.
func TestDotPool_PipelinesConcurrentBurst(t *testing.T) {
	f := &fakeUpstream{answer: answerAfter(50 * time.Millisecond)}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	const n = 2 * maxPipelined
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			query := q(fmt.Sprintf("burst-%d.example.", i))
			resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
			if err != nil {
				t.Errorf("query %d: %v", i, err)
				return
			}
			checkAnswer(t, query, resp)
		}()
	}
	wg.Wait()

	if got := f.dialed.Load(); got != 2 {
		t.Errorf("%d concurrent queries opened %d connections, want 2", n, got)
	}
	if dials, reuses := p.stats(); dials != 2 || reuses != n-2 {
		t.Errorf("stats: dials=%d reuses=%d, want 2 and %d", dials, reuses, n-2)
	}
}

// TestDotPool_OutOfOrderReplies pins that replies are matched by ID, not by
// arrival order: RFC 7766 lets a server answer pipelined queries in any order.
func TestDotPool_OutOfOrderReplies(t *testing.T) {
	const n = 10
	f := &fakeUpstream{answer: func(_ int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		var batch []*dns.Msg
		for q := range qs {
			batch = append(batch, q)
			if len(batch) == n {
				for i := len(batch) - 1; i >= 0; i-- { // reverse order
					reply(answerFor(batch[i]))
				}
				batch = nil
			}
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			query := q(fmt.Sprintf("q%d%s.example.", i, strings.Repeat("x", i)))
			resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
			if err != nil {
				t.Errorf("query %d: %v", i, err)
				return
			}
			checkAnswer(t, query, resp)
		}()
	}
	wg.Wait()
	if got := f.dialed.Load(); got != 1 {
		t.Errorf("opened %d connections, want 1", got)
	}
}

// TestDotPool_DuplicateIDsOnOneConnection pins that two queries carrying the
// same ID can share a connection: the second goes out under another wire ID
// and each caller gets its own reply with its own ID back.
func TestDotPool_DuplicateIDsOnOneConnection(t *testing.T) {
	f := &fakeUpstream{answer: func(_ int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		var batch []*dns.Msg
		for q := range qs {
			if batch = append(batch, q); len(batch) == 2 {
				if batch[0].ID == batch[1].ID {
					panic("two queries were sent with the same wire ID")
				}
				reply(answerFor(batch[1]))
				reply(answerFor(batch[0]))
				batch = nil
			}
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	a, b := q("first.example."), q("second.example.")
	b.ID = a.ID
	var wg sync.WaitGroup
	for _, query := range []*dns.Msg{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
			if err != nil {
				t.Errorf("%v", err)
				return
			}
			checkAnswer(t, query, resp)
		}()
	}
	wg.Wait()
}

// TestDotPool_ConnectionDeathFailsEveryWaiter pins that when a shared
// connection dies, every query on it fails at once with a retryable error,
// instead of waiting out its timeout, and the connection leaves the pool.
func TestDotPool_ConnectionDeathFailsEveryWaiter(t *testing.T) {
	const n = 5
	f := &fakeUpstream{answer: func(_ int, qs <-chan *dns.Msg, _ func(*dns.Msg), closeConn func()) {
		seen := 0
		for range qs {
			if seen++; seen == n {
				closeConn()
			}
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	start := time.Now()
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, retryable, err := p.exchange(context.Background(), testAddr, q(fmt.Sprintf("d%d.example.", i)), 10*time.Second)
			if err == nil || !retryable {
				t.Errorf("query %d: err=%v retryable=%v, want a retryable error", i, err, retryable)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waiters failed after %v; they must fail when the connection dies", elapsed)
	}
	if n := p.liveLen(); n != 0 {
		t.Errorf("the dead connection is still pooled (%d live)", n)
	}
}

// TestDotPool_UnexpectedIDBreaksConnection pins that a reply no query is
// waiting for fails the connection: the stream can no longer be trusted to
// pair replies with queries.
func TestDotPool_UnexpectedIDBreaksConnection(t *testing.T) {
	f := &fakeUpstream{answer: func(_ int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		for q := range qs {
			r := answerFor(q)
			r.ID = q.ID + 1
			reply(r)
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	_, retryable, err := p.exchange(context.Background(), testAddr, q("x.example."), 5*time.Second)
	if !errors.Is(err, errUnexpectedID) || !retryable {
		t.Fatalf("err=%v retryable=%v, want errUnexpectedID and retryable", err, retryable)
	}
	if n := p.liveLen(); n != 0 {
		t.Errorf("connection kept after an unexpected reply (%d live)", n)
	}
}

// TestDotPool_ReplyWithoutQRFailsOnlyThatQuery pins that a reply with QR=0 is
// rejected for its query alone; the framing is intact, so the connection
// stays usable.
func TestDotPool_ReplyWithoutQRFailsOnlyThatQuery(t *testing.T) {
	f := &fakeUpstream{answer: func(_ int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		for q := range qs {
			r := answerFor(q)
			r.Response = !strings.HasPrefix(q.Question[0].Header().Name, "noqr.")
			reply(r)
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	_, retryable, err := p.exchange(context.Background(), testAddr, q("noqr.example."), 5*time.Second)
	if !errors.Is(err, errNotResponse) || retryable {
		t.Fatalf("err=%v retryable=%v, want errNotResponse, not retryable", err, retryable)
	}
	query := q("ok.example.")
	resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
	if err != nil {
		t.Fatalf("connection unusable after a QR=0 reply: %v", err)
	}
	checkAnswer(t, query, resp)
	if got := f.dialed.Load(); got != 1 {
		t.Errorf("opened %d connections, want 1", got)
	}
}

// TestDotPool_LateReplyAfterTimeout pins that a reply arriving after its query
// timed out is discarded quietly, and that a connection which kept answering
// other queries is not torn down because one query was slow.
func TestDotPool_LateReplyAfterTimeout(t *testing.T) {
	f := &fakeUpstream{answer: func(_ int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		for q := range qs {
			go func() {
				if strings.HasPrefix(q.Question[0].Header().Name, "slow.") {
					time.Sleep(300 * time.Millisecond)
				}
				reply(answerFor(q))
			}()
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	slowDone := make(chan error, 1)
	go func() {
		_, _, err := p.exchange(context.Background(), testAddr, q("slow.example."), 150*time.Millisecond)
		slowDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	fast := q("fast.example.")
	resp, _, err := p.exchange(context.Background(), testAddr, fast, 5*time.Second)
	if err != nil {
		t.Fatalf("fast query: %v", err)
	}
	checkAnswer(t, fast, resp)

	if err := <-slowDone; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow query: err=%v, want DeadlineExceeded", err)
	}
	time.Sleep(250 * time.Millisecond) // the late reply arrives meanwhile

	after := q("after.example.")
	resp, _, err = p.exchange(context.Background(), testAddr, after, 5*time.Second)
	if err != nil {
		t.Fatalf("connection broken by a late reply: %v", err)
	}
	checkAnswer(t, after, resp)
	if got := f.dialed.Load(); got != 1 {
		t.Errorf("opened %d connections, want 1 (the late reply must not break it)", got)
	}
}

// TestDotPool_SilentConnectionIsDropped pins that a connection which delivered
// nothing during a query's whole timeout (a half-open socket, say) is failed,
// so the next query dials a fresh one instead of timing out too.
func TestDotPool_SilentConnectionIsDropped(t *testing.T) {
	f := &fakeUpstream{answer: func(conn int, qs <-chan *dns.Msg, reply func(*dns.Msg), _ func()) {
		for q := range qs {
			if conn > 1 { // the first connection never answers
				reply(answerFor(q))
			}
		}
	}}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	if _, _, err := p.exchange(context.Background(), testAddr, q("a.example."), 80*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want DeadlineExceeded", err)
	}
	query := q("b.example.")
	resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
	if err != nil {
		t.Fatalf("query after a silent connection: %v", err)
	}
	checkAnswer(t, query, resp)
	if got := f.dialed.Load(); got != 2 {
		t.Errorf("opened %d connections, want 2", got)
	}
}

// TestDotPool_CapSharesBeyondPipelineLimit pins that the connection cap is
// honoured: with maxConns=1 a burst larger than maxPipelined shares the one
// connection rather than opening more or failing.
func TestDotPool_CapSharesBeyondPipelineLimit(t *testing.T) {
	f := &fakeUpstream{answer: answerAfter(30 * time.Millisecond)}
	p := newTestDotPool(f, 1, time.Minute)
	defer p.close()

	var wg sync.WaitGroup
	for i := range maxPipelined + 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			query := q(fmt.Sprintf("c%d.example.", i))
			resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
			if err != nil {
				t.Errorf("query %d: %v", i, err)
				return
			}
			checkAnswer(t, query, resp)
		}()
	}
	wg.Wait()
	if got := f.dialed.Load(); got != 1 {
		t.Errorf("opened %d connections with maxConns=1", got)
	}
}

// TestDotPool_AddressChangeRetiresConnections pins that a re-resolution to a
// new IP stops using the old connections and closes them.
func TestDotPool_AddressChangeRetiresConnections(t *testing.T) {
	f := &fakeUpstream{answer: answerAfter(0)}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	if _, _, err := p.exchange(context.Background(), "10.0.0.1:853", q("a.example."), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.exchange(context.Background(), "10.0.0.2:853", q("b.example."), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := f.dialed.Load(); got != 2 {
		t.Errorf("opened %d connections, want 2 (one per address)", got)
	}
	if n := p.liveLen(); n != 1 {
		t.Errorf("pool holds %d connections, want only the new address's", n)
	}
	f.mu.Lock()
	old := f.conns[0]
	f.mu.Unlock()
	old.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := old.Read(make([]byte, 1)); err == nil {
		t.Error("the old address's connection was not closed")
	}
}

// TestDotPool_CloseLetsInFlightFinish pins close(): a query already in flight
// completes, later queries fail, and nothing stays open.
func TestDotPool_CloseLetsInFlightFinish(t *testing.T) {
	f := &fakeUpstream{answer: answerAfter(100 * time.Millisecond)}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)

	done := make(chan error, 1)
	query := q("inflight.example.")
	go func() {
		resp, _, err := p.exchange(context.Background(), testAddr, query, 5*time.Second)
		if err == nil && resp.Question[0].Header().Name != "inflight.example." {
			err = errors.New("wrong reply")
		}
		done <- err
	}()
	time.Sleep(30 * time.Millisecond)
	p.close()
	p.close() // idempotent

	if err := <-done; err != nil {
		t.Errorf("in-flight query failed after close(): %v", err)
	}
	if _, _, err := p.exchange(context.Background(), testAddr, q("x.example."), time.Second); !errors.Is(err, errPoolClosed) {
		t.Errorf("query after close(): err=%v, want errPoolClosed", err)
	}
	if n := p.liveLen(); n != 0 {
		t.Errorf("%d connections left after close()", n)
	}
}

// TestDotPool_ReapsIdleConnections pins idle reaping: the single reaper closes
// each idle connection at its own expiry and re-arms for the next.
func TestDotPool_ReapsIdleConnections(t *testing.T) {
	const timeout = 300 * time.Millisecond
	f := &fakeUpstream{answer: answerAfter(30 * time.Millisecond)}
	p := newTestDotPool(f, defaultMaxIdleConns, timeout)
	defer p.close()

	// A burst one past the pipeline limit leaves two idle connections.
	var wg sync.WaitGroup
	for i := range maxPipelined + 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.exchange(context.Background(), testAddr, q(fmt.Sprintf("r%d.example.", i)), 5*time.Second) //nolint:errcheck
		}()
	}
	wg.Wait()
	if n := p.idleLen(); n != 2 {
		t.Fatalf("idle connections = %d, want 2", n)
	}
	// Push the second connection's expiry 250ms later than the first's.
	p.mu.Lock()
	p.conns[1].idleSince = p.conns[1].idleSince.Add(250 * time.Millisecond)
	p.mu.Unlock()

	time.Sleep(timeout + 100*time.Millisecond)
	if n := p.liveLen(); n != 1 {
		t.Fatalf("after the first expiry %d connections remain, want 1", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for p.liveLen() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := p.liveLen(); n != 0 {
		t.Errorf("the reaper did not re-arm for the second connection (%d left)", n)
	}
}

// TestDotPool_AcquireSkipsExpiredConnection pins that a connection idle past
// the timeout is never used, even if the reaper has not run yet.
func TestDotPool_AcquireSkipsExpiredConnection(t *testing.T) {
	f := &fakeUpstream{answer: answerAfter(0)}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	if _, _, err := p.exchange(context.Background(), testAddr, q("a.example."), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.conns[0].idleSince = time.Now().Add(-2 * p.idleTimeout)
	p.mu.Unlock()
	if _, _, err := p.exchange(context.Background(), testAddr, q("b.example."), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := f.dialed.Load(); got != 2 {
		t.Errorf("opened %d connections, want 2 (the expired one must not be reused)", got)
	}
}

// TestDotPool_UsesOneReaperTimer pins that steady traffic reuses one reaper
// timer per pool instead of creating one per query.
func TestDotPool_UsesOneReaperTimer(t *testing.T) {
	f := &fakeUpstream{answer: answerAfter(0)}
	p := newTestDotPool(f, defaultMaxIdleConns, time.Minute)
	defer p.close()

	if _, _, err := p.exchange(context.Background(), testAddr, q("a.example."), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	first := p.reaper
	p.mu.Unlock()
	if first == nil {
		t.Fatal("the reaper was not armed")
	}
	for i := range 200 {
		if _, _, err := p.exchange(context.Background(), testAddr, q(fmt.Sprintf("s%d.example.", i)), 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	same := p.reaper == first
	p.mu.Unlock()
	if !same {
		t.Error("the pool replaced its reaper timer during steady traffic")
	}
	if got := f.dialed.Load(); got != 1 {
		t.Errorf("opened %d connections for sequential queries, want 1", got)
	}
}

// TestDotPool_DialFailureFailsJoinedQueries pins that queries waiting on a
// connection that fails to dial all get the dial error.
func TestDotPool_DialFailureFailsJoinedQueries(t *testing.T) {
	dialErr := errors.New("connection refused")
	var dials atomic.Int32
	p := newDotPool(defaultMaxIdleConns, time.Minute, func(context.Context, string, time.Duration) (net.Conn, error) {
		dials.Add(1)
		time.Sleep(50 * time.Millisecond)
		return nil, dialErr
	})
	defer p.close()

	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := p.exchange(context.Background(), testAddr, q("x.example."), time.Second); !errors.Is(err, dialErr) {
				t.Errorf("err=%v, want the dial error", err)
			}
		}()
	}
	wg.Wait()
	if got := dials.Load(); got != 1 {
		t.Errorf("dialled %d times for one burst, want 1", got)
	}
	if n := p.liveLen(); n != 0 {
		t.Errorf("a failed dial left %d connections", n)
	}
}

func TestSetMaxIdleConns(t *testing.T) {
	t.Cleanup(func() { SetMaxIdleConns(0) })

	if got := effectiveMaxIdleConns(); got != defaultMaxIdleConns {
		t.Fatalf("unset: effectiveMaxIdleConns() = %d, want %d", got, defaultMaxIdleConns)
	}
	SetMaxIdleConns(256)
	if got := effectiveMaxIdleConns(); got != 256 {
		t.Errorf("after SetMaxIdleConns(256) = %d, want 256", got)
	}
	SetMaxIdleConns(0)
	if got := effectiveMaxIdleConns(); got != defaultMaxIdleConns {
		t.Errorf("after SetMaxIdleConns(0) = %d, want default %d", got, defaultMaxIdleConns)
	}
	SetMaxIdleConns(-5)
	if got := effectiveMaxIdleConns(); got != defaultMaxIdleConns {
		t.Errorf("after SetMaxIdleConns(-5) = %d, want default %d", got, defaultMaxIdleConns)
	}
}

// TestPoolHonoursConfiguredCap verifies that a client built after
// SetMaxIdleConns caps its connections at the configured value.
func TestPoolHonoursConfiguredCap(t *testing.T) {
	t.Cleanup(func() { SetMaxIdleConns(0) })
	SetMaxIdleConns(3)

	c, err := NewDoTClient("192.0.2.1:853", TLSOptions{}, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.pool.maxConns != 3 {
		t.Errorf("pool cap = %d, want the configured 3", c.pool.maxConns)
	}
}
