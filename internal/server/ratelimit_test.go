// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// testLimiter returns a limiter for rl with a clock the test moves.
func testLimiter(t *testing.T, rl config.RateLimitConfig) (*rateLimiter, *int64) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Downstream.RateLimit = rl
	l := newRateLimiter(cfg, nil)
	if l == nil {
		t.Fatal("limiter is off")
	}
	now := new(int64)
	l.clock = func() int64 { return *now }
	return l, now
}

func limits(qps, burst, every int) config.RateLimitConfig {
	return config.RateLimitConfig{QueriesPerSecond: qps, Burst: burst, IPv4Prefix: 32, IPv6Prefix: 64, UDPTruncateEvery: every}
}

var (
	clientA = netip.MustParseAddr("198.51.100.10")
	clientB = netip.MustParseAddr("198.51.100.11")
)

func TestRateLimit_Off(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.RateLimit.QueriesPerSecond = 0
	l := newRateLimiter(cfg, nil)
	if l != nil {
		t.Fatal("limiter built with queries_per_second = 0")
	}
	if l.check(clientA, true) != rateAllow || l.check(clientA, false) != rateAllow {
		t.Fatal("a nil limiter limited a query")
	}
}

func TestRateLimit_Bucket(t *testing.T) {
	l, now := testLimiter(t, limits(10, 20, 0))
	for i := range 20 {
		if v := l.check(clientA, false); v != rateAllow {
			t.Fatalf("query %d of the burst: %v, want allowed", i+1, v)
		}
	}
	if v := l.check(clientA, false); v != rateRefuse {
		t.Fatalf("query past the burst: %v, want refused", v)
	}
	*now += int64(100 * time.Millisecond) // one token at 10 per second
	if v := l.check(clientA, false); v != rateAllow {
		t.Fatalf("after 100 ms: %v, want allowed", v)
	}
	if v := l.check(clientA, false); v != rateRefuse {
		t.Fatalf("second query after 100 ms: %v, want refused", v)
	}
	*now += int64(time.Hour) // refills to the burst, not past it
	for range 20 {
		if l.check(clientA, false) != rateAllow {
			t.Fatal("a refilled bucket refused within its burst")
		}
	}
	if l.check(clientA, false) != rateRefuse {
		t.Fatal("the bucket refilled past its burst")
	}
}

// Burst 0 means the rate.
func TestRateLimit_BurstDefaultsToRate(t *testing.T) {
	l, _ := testLimiter(t, limits(5, 0, 0))
	for range 5 {
		if l.check(clientA, false) != rateAllow {
			t.Fatal("refused within the rate")
		}
	}
	if l.check(clientA, false) != rateRefuse {
		t.Fatal("allowed past the rate")
	}
}

// UDP and the connection-based transports count apart, so a forged UDP
// flood in a client's name leaves its TCP queries answered.
func TestRateLimit_UDPAndStreamApart(t *testing.T) {
	l, _ := testLimiter(t, limits(1, 1, 0))
	if l.check(clientA, true) != rateAllow || l.check(clientA, true) != rateDrop {
		t.Fatal("UDP bucket of one query: want allow then drop")
	}
	if l.check(clientA, false) != rateAllow {
		t.Fatal("TCP query refused after the UDP bucket emptied")
	}
	if l.check(clientB, true) != rateAllow {
		t.Fatal("another client was limited")
	}
}

var verdictLetter = map[rateVerdict]string{rateDrop: "D", rateTruncate: "T", rateAllow: "A", rateRefuse: "R"}

func TestRateLimit_TruncateEvery(t *testing.T) {
	for _, tc := range []struct {
		every int
		want  string
	}{
		{0, "DDDDDD"},
		{1, "TTTTTT"},
		{2, "DTDTDT"},
		{3, "DDTDDT"},
	} {
		l, _ := testLimiter(t, limits(1, 1, tc.every))
		l.check(clientA, true) // the one token
		got := ""
		for range 6 {
			got += verdictLetter[l.check(clientA, true)]
		}
		if got != tc.want {
			t.Errorf("udp_truncate_every=%d: %s, want %s", tc.every, got, tc.want)
		}
	}
}

func TestRateLimit_Prefixes(t *testing.T) {
	rl := limits(1, 1, 0)
	rl.IPv4Prefix, rl.IPv6Prefix = 24, 56
	l, _ := testLimiter(t, rl)
	pairs := []struct {
		a, b string
		same bool
	}{
		{"10.1.2.3", "10.1.2.200", true},
		{"10.1.3.3", "10.1.4.3", false},
		{"2001:db8:0:ff::1", "2001:db8:0:aa::2", true},
		{"2001:db8:1:100::1", "2001:db8:1:200::1", false},
		{"::ffff:10.9.9.1", "10.9.9.2", true}, // a mapped address is its IPv4 one
	}
	for _, p := range pairs {
		l.check(netip.MustParseAddr(p.a), false)
		second := l.check(netip.MustParseAddr(p.b), false)
		if (second == rateRefuse) != p.same {
			t.Errorf("%s then %s: %v, want shared bucket=%v", p.a, p.b, second, p.same)
		}
	}
}

func TestRateLimit_Exempt(t *testing.T) {
	rl := limits(1, 1, 0)
	rl.Exempt = []string{"127.0.0.0/8", "::1/128", "192.0.2.0/24"}
	l, _ := testLimiter(t, rl)
	for _, a := range []string{"127.0.0.1", "::1", "192.0.2.77", "::ffff:127.0.0.1"} {
		for range 50 {
			if l.check(netip.MustParseAddr(a), true) != rateAllow {
				t.Fatalf("exempt %s limited", a)
			}
		}
	}
	if l.check(netip.Addr{}, true) != rateAllow {
		t.Error("an invalid address was limited")
	}
}

// Past maxTracked clients, new ones share one bucket per class, so
// spoofed sources cannot grow the limiter without bound; known clients
// keep theirs.
func TestRateLimit_TrackedClientsBounded(t *testing.T) {
	l, _ := testLimiter(t, limits(1, 1, 0))
	l.maxTracked = 100
	known := netip.MustParseAddr("10.0.0.1")
	l.check(known, false)
	for i := range 10000 {
		l.check(netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)}), false)
	}
	if n := l.tracked.Load(); n > l.maxTracked+2 {
		t.Fatalf("tracking %d clients, want at most %d", n, l.maxTracked+2)
	}
	// The flood shares the overflow bucket, which is empty now.
	if l.check(netip.MustParseAddr("172.31.0.1"), false) != rateRefuse {
		t.Error("a client past the cap was not limited by the shared bucket")
	}
	if l.check(known, false) != rateRefuse {
		t.Error("a known client lost its own bucket")
	}
}

// Idle clients are forgotten once their bucket would be full again.
func TestRateLimit_Sweep(t *testing.T) {
	l, now := testLimiter(t, limits(10, 10, 0))
	for i := range 1000 {
		l.check(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), false)
	}
	if n := l.tracked.Load(); n != 1000 {
		t.Fatalf("tracking %d, want 1000", n)
	}
	*now += int64(2 * rateSweepEvery)
	// 8192 new clients touch each of the 256 shards (all but surely), and
	// the first touch sweeps it.
	for i := range 8192 {
		l.check(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), false)
	}
	if n := l.tracked.Load(); n > 8192 {
		t.Errorf("tracking %d after the idle clients' sweep, want the 8192 new ones at most", n)
	}
}

func TestRateLimit_Concurrent(t *testing.T) {
	l, _ := testLimiter(t, limits(1000, 1000, 2))
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 5000 {
				l.check(netip.AddrFrom4([4]byte{10, byte(g), byte(i >> 8), byte(i)}), i%2 == 0)
				l.check(clientA, i%2 == 0)
			}
		})
	}
	wg.Wait()
}

// rateLimitedHandler is a handler whose clients may send one query, with
// every second UDP query over the limit truncated.
func rateLimitedHandler() *Handler {
	cfg := config.DefaultConfig()
	cfg.Downstream.RateLimit = limits(1, 1, 2)
	cfg.Downstream.RateLimit.Exempt = nil
	return securityHandler(cfg)
}

// localhostQuery is a localhost. A query, which a local zone answers.
func localhostQuery(t *testing.T) []byte {
	t.Helper()
	m := makeQuery("localhost.", dns.TypeA)
	if err := m.Pack(); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), dnsmsg.Wire(m)...)
}

func TestRateLimit_DNSListener(t *testing.T) {
	wire := localhostQuery(t)
	q := func() *dns.Msg { return questionParsed(t, wire) }
	t.Run("udp", func(t *testing.T) {
		ph := &plainHandler{handler: rateLimitedHandler(), protocol: "plain"}
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
		var replies []string
		for range 5 {
			w := &captureWriter{addr: addr}
			ph.ServeDNS(context.Background(), w, q())
			switch b := w.reply(); {
			case b == nil:
				replies = append(replies, "none")
			default:
				m := parseReply(t, b)
				if m.Truncated {
					if len(m.Answer)+len(m.Ns)+len(m.Extra) != 0 || len(b) > len(wire) {
						t.Errorf("truncated reply of %d octets with records, want an empty one no larger than the query", len(b))
					}
					replies = append(replies, "TC")
				} else {
					replies = append(replies, dns.RcodeToString[m.Rcode])
				}
			}
		}
		if got := fmt.Sprint(replies); got != "[NOERROR none TC none TC]" {
			t.Errorf("replies %s, want [NOERROR none TC none TC]", got)
		}
	})
	t.Run("tcp", func(t *testing.T) {
		ph := &plainHandler{handler: rateLimitedHandler(), protocol: "plain"}
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
		var replies []string
		for range 3 {
			w := &captureWriter{addr: addr}
			ph.ServeDNS(context.Background(), w, q())
			replies = append(replies, dns.RcodeToString[parseReply(t, w.reply()).Rcode])
		}
		if got := fmt.Sprint(replies); got != "[NOERROR REFUSED REFUSED]" {
			t.Errorf("replies %s, want [NOERROR REFUSED REFUSED]", got)
		}
	})
}

func TestRateLimit_DoH(t *testing.T) {
	h := rateLimitedHandler()
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	var rcodes []string
	for range 3 {
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(localhostQuery(t)))
		req.Header.Set("Content-Type", "application/dns-message")
		rec := httptest.NewRecorder()
		dohHandler(rec, req, h, logger)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d, want 200", rec.Code)
		}
		rcodes = append(rcodes, dns.RcodeToString[parseReply(t, rec.Body.Bytes()).Rcode])
	}
	if got := fmt.Sprint(rcodes); got != "[NOERROR REFUSED REFUSED]" {
		t.Errorf("rcodes %s, want [NOERROR REFUSED REFUSED]", got)
	}
}

func BenchmarkRateLimit_OneClient(b *testing.B) {
	cfg := config.DefaultConfig()
	cfg.Downstream.RateLimit.QueriesPerSecond = 1 << 30
	l := newRateLimiter(cfg, nil)
	b.ReportAllocs()
	for b.Loop() {
		l.check(clientA, true)
	}
}

func BenchmarkRateLimit_ManyClients(b *testing.B) {
	cfg := config.DefaultConfig()
	l := newRateLimiter(cfg, nil)
	addrs := make([]netip.Addr, 65536)
	for i := range addrs {
		addrs[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		l.check(addrs[i&0xffff], true)
		i++
	}
}

func BenchmarkRateLimit_Parallel(b *testing.B) {
	cfg := config.DefaultConfig()
	l := newRateLimiter(cfg, nil)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			l.check(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), true)
			i++
		}
	})
}
