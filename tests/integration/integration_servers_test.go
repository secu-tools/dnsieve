// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build integration

package integration

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// An upstream with several servers, end to end: a config file with a
// servers list over real UDP, DoH and DoT servers on loopback, loaded and
// served the way dnsieve does.

// answerFor answers q with 0.0.0.0 for names under ads.example, else ip.
func answerFor(q *dns.Msg, ip string) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	name := q.Question[0].Header().Name
	if strings.HasSuffix(name, "ads.example.") {
		ip = "0.0.0.0"
	}
	resp.Answer = []dns.RR{&dns.A{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr(ip)},
	}}
	return resp
}

// startUDP serves DNS on a loopback UDP port; handler nil reads queries
// and never answers. It returns the address and a query counter.
func startUDP(t *testing.T, handler func(*dns.Msg) *dns.Msg) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var calls atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			calls.Add(1)
			if handler == nil {
				continue
			}
			q := new(dns.Msg)
			dnsmsg.SetWire(q, buf[:n])
			if q.Unpack() != nil || len(q.Question) == 0 {
				continue
			}
			resp := handler(q)
			if resp.Pack() == nil {
				_, _ = pc.WriteTo(dnsmsg.Wire(resp), from)
			}
		}
	}()
	return pc.LocalAddr().String(), &calls
}

// startDoH serves DNS over HTTPS (RFC 8484, GET and POST) with cd's
// certificate. While failing is set it answers HTTP 500.
func startDoH(t *testing.T, cd *testutil.Cert, ip string) (string, *atomic.Int64, *atomic.Bool) {
	t.Helper()
	var calls atomic.Int64
	var failing atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if failing.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		var wire []byte
		var err error
		if r.Method == http.MethodGet {
			wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		} else {
			wire, err = io.ReadAll(io.LimitReader(r.Body, 65535))
		}
		q := new(dns.Msg)
		dnsmsg.SetWire(q, wire)
		if err != nil || q.Unpack() != nil || len(q.Question) == 0 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := answerFor(q, ip)
		if err := resp.Pack(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsmsg.Wire(resp))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cd.TLS}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query", &calls, &failing
}

// pinOf returns the certificate's SHA-256 in the form openssl prints.
func pinOf(cd *testutil.Cert) string {
	sum := sha256.Sum256(cd.TLS.Leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func ask(t *testing.T, port int, name string) (*dns.Msg, time.Duration) {
	t.Helper()
	start := time.Now()
	r := queryUDPIntegration(t, port, name)
	return r, time.Since(start)
}

func firstA(r *dns.Msg) string {
	for _, rr := range r.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.Addr.String()
		}
	}
	return ""
}

func TestServers_FailoverEndToEnd(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	silent, silentCalls := startUDP(t, nil)
	dohURL, dohCalls, dohFailing := startDoH(t, cd, "192.0.2.1")
	var dotCalls atomic.Int64
	dot := testutil.StartDoTServer(t, &tls.Config{Certificates: []tls.Certificate{cd.TLS}}, func(q *dns.Msg) *dns.Msg {
		dotCalls.Add(1)
		return answerFor(q, "192.0.2.2")
	}, nil)
	blocker, _ := startUDP(t, func(q *dns.Msg) *dns.Msg { return answerFor(q, "192.0.2.9") })

	const timeout = 1200 * time.Millisecond
	port := findFreePort(t)
	port, warns := serveConfigFile(t, fmt.Sprintf(`
[[upstream]]
name = "Local"
strategy = "failover"
tls = { verify_certificates = false, cert_sha256 = [%q] }
servers = [
  { address = %q, protocol = "udp" },
  { address = %q, protocol = "doh" },
  {
    address = %q,
    protocol = "dot",
  },
]

[[upstream]]
address = %q
protocol = "udp"
name = "Blocker"

[upstream_settings]
timeout_ms = %d
bootstrap_dns = ""

[downstream.plain]
enabled = true
listen_addresses = ["127.0.0.1"]
port = %d

[blocking]
ede_code = 15

[cache]
enabled = true
min_ttl = 0
`, pinOf(cd), silent, dohURL, dot, blocker, timeout.Milliseconds(), port))
	for _, w := range warns {
		if strings.Contains(w, "Unknown setting") {
			t.Errorf("config warning: %s", w)
		}
	}

	// 1. The silent UDP server is hedged after half the timeout (it has no
	// RTT yet); the DoH server answers, and the answer is cached.
	r, took := ask(t, port, "a.example.")
	if r.Rcode != dns.RcodeSuccess || firstA(r) != "192.0.2.1" {
		t.Fatalf("a.example: %v", r)
	}
	if took >= timeout {
		t.Errorf("took %v: the silent server must be hedged, not waited out", took)
	}
	if silentCalls.Load() != 1 || dohCalls.Load() != 1 || dotCalls.Load() != 0 {
		t.Errorf("calls silent=%d doh=%d dot=%d, want 1, 1, 0", silentCalls.Load(), dohCalls.Load(), dotCalls.Load())
	}
	r, _ = ask(t, port, "a.example.")
	if firstA(r) != "192.0.2.1" || dohCalls.Load() != 1 {
		t.Errorf("the failed-over answer must be cached: doh calls %d", dohCalls.Load())
	}

	// 2. Block wins: the other upstream blocks ads.example.
	r, _ = ask(t, port, "x.ads.example.")
	if firstA(r) != "0.0.0.0" {
		t.Errorf("x.ads.example must be blocked by the second upstream: %v", r)
	}

	// 3. Once the silent server has timed out twice, it is skipped.
	time.Sleep(timeout + 500*time.Millisecond)
	before := silentCalls.Load()
	r, took = ask(t, port, "b.example.")
	if firstA(r) != "192.0.2.1" || silentCalls.Load() != before || took > 300*time.Millisecond {
		t.Errorf("down server still asked: calls %d -> %d, took %v", before, silentCalls.Load(), took)
	}

	// 4. The DoH server fails: DoT takes over within the same lookup.
	dohFailing.Store(true)
	r, _ = ask(t, port, "c.example.")
	if r.Rcode != dns.RcodeSuccess || firstA(r) != "192.0.2.2" || dotCalls.Load() != 1 {
		t.Errorf("want DoT's answer after DoH failed: %v (dot calls %d)", r, dotCalls.Load())
	}
}

// fastest asks every server; the first answer is used.
func TestServers_FastestEndToEnd(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	dohURL, dohCalls, _ := startDoH(t, cd, "192.0.2.1")
	var dotCalls atomic.Int64
	dot := testutil.StartDoTServer(t, &tls.Config{Certificates: []tls.Certificate{cd.TLS}}, func(q *dns.Msg) *dns.Msg {
		dotCalls.Add(1)
		return answerFor(q, "192.0.2.1")
	}, nil)
	port := findFreePort(t)
	port, _ = serveConfigFile(t, fmt.Sprintf(`
[[upstream]]
strategy = "fastest"
tls = { verify_certificates = false, cert_sha256 = [%q] }
servers = [
  { address = %q, protocol = "doh" },
  { address = %q, protocol = "dot" },
]

[upstream_settings]
timeout_ms = 2000
bootstrap_dns = ""

[downstream.plain]
enabled = true
listen_addresses = ["127.0.0.1"]
port = %d

[cache]
enabled = false
`, pinOf(cd), dohURL, dot, port))

	for i := range 3 {
		if r, _ := ask(t, port, fmt.Sprintf("n%d.example.", i)); firstA(r) != "192.0.2.1" {
			t.Fatalf("query %d: %v", i, r)
		}
	}
	// The losing server's queries may still be in flight when the answer is
	// used; they arrive within the query timeout.
	deadline := time.Now().Add(2 * time.Second)
	for dohCalls.Load()+dotCalls.Load() < 6 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if dohCalls.Load() != 3 || dotCalls.Load() != 3 {
		t.Errorf("fastest asks every server: doh=%d dot=%d, want 3 each", dohCalls.Load(), dotCalls.Load())
	}
}

// adaptive asks both servers once, then only the one that was faster, and
// moves to the other when that one fails.
func TestServers_AdaptiveEndToEnd(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	dohURL, dohCalls, dohFailing := startDoH(t, cd, "192.0.2.1")
	var dotCalls atomic.Int64
	dot := testutil.StartDoTServer(t, &tls.Config{Certificates: []tls.Certificate{cd.TLS}}, func(q *dns.Msg) *dns.Msg {
		dotCalls.Add(1)
		time.Sleep(300 * time.Millisecond)
		return answerFor(q, "192.0.2.2")
	}, nil)
	port := findFreePort(t)
	port, warns := serveConfigFile(t, fmt.Sprintf(`
[[upstream]]
strategy = "adaptive"
tls = { verify_certificates = false, cert_sha256 = [%q] }
servers = [
  { address = %q, protocol = "dot" },
  { address = %q, protocol = "doh" },
]

[upstream_settings]
timeout_ms = 3000
bootstrap_dns = ""

[downstream.plain]
enabled = true
listen_addresses = ["127.0.0.1"]
port = %d

[cache]
enabled = false
`, pinOf(cd), dot, dohURL, port))
	for _, w := range warns {
		if strings.Contains(w, "strategy") {
			t.Errorf("unexpected warning %q", w)
		}
	}

	if r, _ := ask(t, port, "first.example."); firstA(r) != "192.0.2.1" {
		t.Fatalf("first query: %v, want the faster DoH server's answer", r)
	}
	time.Sleep(600 * time.Millisecond) // the DoT server answers too
	for i := range 10 {
		if r, _ := ask(t, port, fmt.Sprintf("n%d.example.", i)); firstA(r) != "192.0.2.1" {
			t.Fatalf("query %d: %v", i, r)
		}
	}
	// The DoT server may be asked once more as a hedge on a busy machine.
	if dohCalls.Load() != 11 || dotCalls.Load() > 3 {
		t.Errorf("doh=%d dot=%d, want 11 and about 1", dohCalls.Load(), dotCalls.Load())
	}

	// A block from the server in use is the upstream's block.
	if r, _ := ask(t, port, "x.ads.example."); firstA(r) != "0.0.0.0" {
		t.Errorf("blocked name: %v", r)
	}

	dohFailing.Store(true)
	for i := range 3 {
		if r, _ := ask(t, port, fmt.Sprintf("m%d.example.", i)); r.Rcode != dns.RcodeSuccess || firstA(r) != "192.0.2.2" {
			t.Fatalf("query %d after DoH failed: %v, want DoT's answer", i, r)
		}
	}
}
