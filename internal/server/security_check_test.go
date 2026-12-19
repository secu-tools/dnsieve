// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Security regression tests for the downstream listeners and the query
// pipeline: client access control (SEC-03), client connection limits
// (SEC-01), the per-client share of upstream lookups (SEC-02) and DoH CORS
// (SEC-04). Everything runs in-process, on loopback, with mock upstreams.
package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// securityHandler builds a handler for cfg with no upstreams: the tests
// query local-zone names, which never reach one.
func securityHandler(cfg *config.Config) *Handler {
	h, _ := buildTestHandler(cfg, cache.New(100, 3600, 60, 0), quietLogger(), nil, nil)
	return h
}

// exchangeTCP dials addr and sends one local-zone query; it reports whether
// the server answered it.
func exchangeTCP(t *testing.T, addr string) (net.Conn, bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return nil, false
	}
	c.SetDeadline(time.Now().Add(time.Second))
	r, err := testutil.ExchangeStream(c, makeQuery("localhost.", dns.TypeA))
	return c, err == nil && r.Rcode == dns.RcodeSuccess
}

// --- SEC-03: access control -------------------------------------------------

// The default allow list admits loopback, private and link-local clients and
// refuses public ones, including IPv4-mapped and zoned forms.
func TestSecurity_DefaultAccessListRefusesPublicClients(t *testing.T) {
	acl := newAccessList(config.DefaultConfig())
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.20.30.40", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"192.168.1.10", true},
		{"169.254.10.1", true},
		{"::1", true},
		{"fd12:3456::1", true},
		{"fe80::1%eth0", true},
		{"::ffff:10.0.0.1", true},
		{"8.8.8.8", false},
		{"203.0.113.5", false},
		{"172.32.0.1", false},
		{"100.64.0.1", false}, // CGNAT is not in the default list
		{"2001:db8::1", false},
		{"::ffff:8.8.8.8", false},
	} {
		if got := acl.allowed(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("allowed(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// A client outside the allow list gets no UDP reply at all (nothing to
// reflect) and its TCP connection is closed at accept; an allowed client is
// served on the same listener.
func TestSecurity_RefusedClientGetsNoReply(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.AccessControl.Allow = []string{"10.0.0.0/8"} // loopback not allowed
	port := testutil.FreePort(t)
	servePlainOnPort(t, securityHandler(cfg), port)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitForTCPPort(t, addr) // it never answers this client, so waitForDNS cannot be used

	q := makeQueryWithOPT("localhost.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	u, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.Write(q.Data[dns.MsgPrefixSize:]); err != nil {
		t.Fatal(err)
	}
	u.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := u.Read(make([]byte, 2048)); err == nil {
		t.Errorf("refused client got a %d-byte UDP reply; want none", n)
	}

	if c, ok := exchangeTCP(t, addr); ok {
		c.Close()
		t.Error("refused client was answered over TCP; want the connection closed")
	} else if c != nil {
		c.Close()
	}

	// A listener with the default allow list serves loopback.
	cfg2 := config.DefaultConfig()
	port2 := testutil.FreePort(t)
	startPlainListenerOnPort(t, securityHandler(cfg2), port2)
	c, ok := exchangeTCP(t, fmt.Sprintf("127.0.0.1:%d", port2))
	if c != nil {
		c.Close()
	}
	if !ok {
		t.Error("loopback client not served with the default allow list")
	}
}

// --- SEC-01: client connection limits ---------------------------------------

// The defaults set both connection limits, at enterprise scale.
func TestSecurity_ConnectionLimitDefaults(t *testing.T) {
	l := config.DefaultConfig().Downstream.Limits
	if l.MaxConnections < 16384 || l.MaxConnectionsPerIP < 1024 {
		t.Errorf("defaults max_connections=%d max_connections_per_ip=%d; want large but finite limits",
			l.MaxConnections, l.MaxConnectionsPerIP)
	}
	if l.MaxConnectionsPerIP > l.MaxConnections {
		t.Errorf("per-IP limit %d above the total %d", l.MaxConnectionsPerIP, l.MaxConnections)
	}
}

// One client cannot hold more than max_connections_per_ip connections, and a
// closed connection gives its slot back.
func TestSecurity_ConnectionsPerIPAreCapped(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.Limits.MaxConnectionsPerIP = 8
	h := securityHandler(cfg)
	port := testutil.FreePort(t)
	startPlainListenerOnPort(t, h, port)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	served := 0
	for range 12 {
		c, ok := exchangeTCP(t, addr)
		if c != nil {
			held = append(held, c)
		}
		if ok {
			served++
		}
	}
	if served != 8 {
		t.Fatalf("served %d of 12 connections from one IP; want exactly 8", served)
	}

	// Close the served ones; their slots come back.
	for _, c := range held {
		c.Close()
	}
	held = nil
	loop := netip.MustParseAddr("127.0.0.1")
	waitFor(t, "slots released", func() bool { return h.conns.perIP.get(loop) == 0 })
	c, ok := exchangeTCP(t, addr)
	if c != nil {
		held = append(held, c)
	}
	if !ok {
		t.Error("new connection refused after the others closed")
	}
}

// max_connections caps every client together.
func TestSecurity_TotalConnectionsAreCapped(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.Limits.MaxConnections = 4
	cfg.Downstream.Limits.MaxConnectionsPerIP = 0
	l := newConnLimiter(cfg, newAccessList(cfg), nil)
	a, b := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
	for i := range 4 {
		ip := a
		if i%2 == 1 {
			ip = b
		}
		if !l.take(ip, false) {
			t.Fatalf("slot %d refused below the limit", i+1)
		}
	}
	if l.take(netip.MustParseAddr("10.0.0.3"), false) {
		t.Error("fifth connection accepted with max_connections = 4")
	}
	l.give(a)
	if !l.take(netip.MustParseAddr("10.0.0.3"), false) {
		t.Error("slot not reusable after give")
	}
}

// max_connections is lowered to fit the file-descriptor limit, never raised.
func TestSecurity_ConnectionLimitFitsFDLimit(t *testing.T) {
	budget := fdConnectionBudget()
	if budget == 0 {
		t.Skip("no file-descriptor limit on this platform")
	}
	cfg := config.DefaultConfig()
	cfg.Downstream.Limits.MaxConnections = 1 << 30
	if got := newConnLimiter(cfg, newAccessList(cfg), nil).maxTotal; got != budget {
		t.Errorf("maxTotal = %d, want the descriptor budget %d", got, budget)
	}
	cfg.Downstream.Limits.MaxConnections = 3
	if got := newConnLimiter(cfg, newAccessList(cfg), nil).maxTotal; got != 3 {
		t.Errorf("maxTotal = %d, want the configured 3", got)
	}
}

// DoH idle connections follow tcp_keepalive.client_timeout_sec.
func TestSecurity_DoHIdleTimeoutFollowsClientTimeout(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.TCPKeepalive.ClientTimeoutSec = 15
	if got := dohIdleTimeout(cfg); got != 15*time.Second {
		t.Errorf("DoH idle timeout = %v, want 15s", got)
	}
}

// --- SEC-02: per-client share of upstream lookups ---------------------------

// With every slot but one busy because of one client, a second client still
// gets a lookup: the first is held to LookupFairnessThreshold of the slots.
func TestSecurity_OneClientCannotTakeAllLookupSlots(t *testing.T) {
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, limitConfig(4), up)
	released := false
	release := func() {
		if !released {
			released = true
			close(up.release)
		}
	}
	defer release()

	busy := WithClientMeta(context.Background(), &ClientMeta{IP: "192.0.2.10", Port: 1000, Protocol: "plain", Addr: netip.MustParseAddr("192.0.2.10")})
	for i := range 3 {
		go h.HandleQuery(busy, makeQuery(fmt.Sprintf("n%d.slow-zone.net.", i), dns.TypeA))
		waitFor(t, fmt.Sprintf("%d lookups in flight", i+1), func() bool { return up.calls.Load() == int32(i+1) })
	}
	// The busy client's fourth lookup is over its share: turned away.
	if r := h.HandleQuery(busy, makeQuery("n3.slow-zone.net.", dns.TypeA)); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("busy client's lookup over its share: rcode %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
	}

	other := WithClientMeta(context.Background(), &ClientMeta{IP: "192.0.2.20", Port: 2000, Protocol: "plain", Addr: netip.MustParseAddr("192.0.2.20")})
	done := make(chan *dns.Msg, 1)
	go func() { done <- h.HandleQuery(other, makeQuery("www.example.org.", dns.TypeA)) }()
	waitFor(t, "second client's lookup", func() bool { return up.calls.Load() == 4 })
	release()

	if resp := <-done; resp.Rcode != dns.RcodeSuccess {
		t.Errorf("second client got %s; want NOERROR", dns.RcodeToString[resp.Rcode])
	}
}

// Below the fairness threshold, and for exempt forwarders, the share does
// not apply.
func TestSecurity_LookupShareExemptAndOff(t *testing.T) {
	cfg := limitConfig(4)
	cfg.UpstreamSettings.LookupQuotaExempt = []string{"192.0.2.10"}
	up := newGatedClient("up")
	h, _ := sharedTestHandler(t, cfg, up)
	defer close(up.release)

	fwd := WithClientMeta(context.Background(), &ClientMeta{IP: "192.0.2.10", Port: 53, Protocol: "plain", Addr: netip.MustParseAddr("192.0.2.10")})
	for i := range 4 {
		go h.HandleQuery(fwd, makeQuery(fmt.Sprintf("f%d.slow-zone.net.", i), dns.TypeA))
		waitFor(t, fmt.Sprintf("%d forwarder lookups", i+1), func() bool { return up.calls.Load() == int32(i+1) })
	}
	if n := h.gate.perClient.clients(); n != 0 {
		t.Errorf("exempt forwarder counted against a share (%d clients tracked)", n)
	}

	off := limitConfig(4)
	off.UpstreamSettings.MaxLookupsPerClient = 0
	h2, _ := sharedTestHandler(t, off, newGatedClient("up2"))
	if h2.gate.clientQuota != 0 {
		t.Errorf("max_lookups_per_client = 0 left a share of %d", h2.gate.clientQuota)
	}
}

// The default share is a quarter of the default lookup limit, which is sized
// for a large deployment.
func TestSecurity_LookupShareDefaults(t *testing.T) {
	u := config.DefaultConfig().UpstreamSettings
	if u.MaxConcurrentLookups != 4096 || u.MaxLookupsPerClient != 1024 {
		t.Errorf("max_concurrent_lookups=%d max_lookups_per_client=%d; want 4096 and 1024",
			u.MaxConcurrentLookups, u.MaxLookupsPerClient)
	}
}

// --- SEC-04: DoH CORS ---------------------------------------------------------

func dohCORS(t *testing.T, allowed []string, origin string) http.Header {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Downstream.DoH.CORSAllowOrigins = allowed
	req := httptest.NewRequest(http.MethodGet, "/dns-query?name=localhost&type=A", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.Header.Set("Accept", "application/dns-json")
	rec := httptest.NewRecorder()
	dohHandler(rec, req, securityHandler(cfg), quietLogger())
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	return rec.Header()
}

// By default no web origin may read DoH answers; a listed origin may, and an
// unlisted one still may not.
func TestSecurity_DoHCORSIsOptIn(t *testing.T) {
	if got := dohCORS(t, nil, "https://unrelated-site.example").Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("default: Access-Control-Allow-Origin = %q, want none", got)
	}
	allowed := []string{"https://app.example"}
	if got := dohCORS(t, allowed, "https://app.example").Get("Access-Control-Allow-Origin"); got != "https://app.example" {
		t.Errorf("listed origin: Access-Control-Allow-Origin = %q", got)
	}
	if got := dohCORS(t, allowed, "https://unrelated-site.example").Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("unlisted origin: Access-Control-Allow-Origin = %q, want none", got)
	}
	if got := dohCORS(t, []string{"*"}, "https://any.example").Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf(`"*" configured: Access-Control-Allow-Origin = %q`, got)
	}
	if got := dohCORS(t, allowed, "https://app.example").Get("Access-Control-Allow-Private-Network"); got != "" {
		t.Errorf("Access-Control-Allow-Private-Network sent: %q", got)
	}
}

// The connection budget is computed in 64 bits and clamped, so a huge or
// unlimited descriptor limit cannot overflow a 32-bit int (linux/386,
// linux/arm) and collapse the limit to 1.
func TestSecurity_ConnectionBudgetNoOverflow(t *testing.T) {
	for _, tc := range []struct {
		fd   uint64
		want int
	}{
		{0, 0},
		{1, 1},
		{4, 3},
		{1024, 768},
		{1 << 20, 786432},
		{30_000_000, 22_500_000},    // overflowed int32 before
		{3_000_000_000, 1610612735}, // above MaxInt32
		{^uint64(0), 1610612735},    // RLIM_INFINITY
		{1<<63 + 12345, 1610612735}, // any huge value
	} {
		if got := connectionBudget(tc.fd); got != tc.want {
			t.Errorf("connectionBudget(%d) = %d, want %d", tc.fd, got, tc.want)
		}
	}
}

// addrWriter is a ResponseWriter whose remote address is addr; it records
// whether a reply was written.
type addrWriter struct {
	dns.ResponseWriter
	addr    net.Addr
	written bool
}

func (w *addrWriter) RemoteAddr() net.Addr { return w.addr }
func (w *addrWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (w *addrWriter) Write(b []byte) (int, error) { w.written = true; return len(b), nil }
func (w *addrWriter) Close() error                { return nil }

// unknownAddr is a net.Addr of a kind addrIP does not know.
type unknownAddr struct{}

func (unknownAddr) Network() string { return "other" }
func (unknownAddr) String() string  { return "203.0.113.9:53" }

// A query whose source address cannot be read is dropped, as the accept
// path closes such connections, rather than served unchecked.
func TestSecurity_UnknownSourceAddressDropped(t *testing.T) {
	ph := &plainHandler{handler: securityHandler(config.DefaultConfig()), protocol: "plain"}
	q := new(dns.Msg)
	q.ID = 1
	for _, addr := range []net.Addr{unknownAddr{}, nil, (*net.UDPAddr)(nil)} {
		w := &addrWriter{addr: addr}
		ph.ServeDNS(context.Background(), w, q)
		if w.written {
			t.Errorf("source %#v: query was answered, want dropped", addr)
		}
	}
	w := &addrWriter{addr: &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 5353}}
	ph.ServeDNS(context.Background(), w, q)
	if w.written {
		t.Error("public source: query was answered, want dropped")
	}
}
