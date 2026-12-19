// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// testForwarded trusts 127.0.0.0/8, ::1 and 10.0.0.0/24, the proxies of
// these tests.
func testForwarded(t *testing.T, header string) *forwarded {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Downstream.DoH.Forwarded = config.ForwardedConfig{
		Enabled: true, Header: header, TrustedProxies: []string{"127.0.0.0/8", "::1/128", "10.0.0.0/24"},
	}
	return newForwarded(cfg)
}

var (
	proxyPeer     = netip.MustParseAddr("127.0.0.1")
	untrustedPeer = netip.MustParseAddr("192.168.1.50")
)

func TestForwarded_Client(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		peer   netip.Addr
		values []string
		want   string // "" = the peer, not from the header; "refused" = unknown client
	}{
		{"no header", "X-Forwarded-For", proxyPeer, nil, ""},
		{"one client", "X-Forwarded-For", proxyPeer, []string{"203.0.113.5"}, "203.0.113.5"},
		{"header ignored from an untrusted peer", "X-Forwarded-For", untrustedPeer, []string{"203.0.113.5"}, ""},
		// A client cannot pass for another by writing the header itself:
		// its own address, which the proxy appends, is read first.
		{"spoofed entry on the left", "X-Forwarded-For", proxyPeer, []string{"10.0.0.99, 192.0.2.1, 203.0.113.5"}, "203.0.113.5"},
		{"trusted hops skipped", "X-Forwarded-For", proxyPeer, []string{"203.0.113.5, 10.0.0.2, 10.0.0.3"}, "203.0.113.5"},
		{"repeated lines are one list", "X-Forwarded-For", proxyPeer, []string{"198.51.100.1", "203.0.113.5, 10.0.0.2"}, "203.0.113.5"},
		{"every hop trusted: the leftmost", "X-Forwarded-For", proxyPeer, []string{"10.0.0.7, 10.0.0.2"}, "10.0.0.7"},
		{"address with a port", "X-Forwarded-For", proxyPeer, []string{"203.0.113.5:4711"}, "203.0.113.5"},
		{"bracketed IPv6 with a port", "X-Forwarded-For", proxyPeer, []string{"[2001:db8::5]:4711"}, "2001:db8::5"},
		{"bare IPv6", "X-Forwarded-For", proxyPeer, []string{"2001:db8::5"}, "2001:db8::5"},
		{"mapped IPv4", "X-Forwarded-For", proxyPeer, []string{"::ffff:203.0.113.5"}, "203.0.113.5"},
		{"garbage: refused", "X-Forwarded-For", proxyPeer, []string{"not-an-ip"}, "refused"},
		{"garbage past a trusted hop: refused", "X-Forwarded-For", proxyPeer, []string{"junk, 10.0.0.2"}, "refused"},
		{"empty value: refused", "X-Forwarded-For", proxyPeer, []string{""}, "refused"},
		{"garbage left of the client is never read", "X-Forwarded-For", proxyPeer, []string{"junk, 203.0.113.5"}, "203.0.113.5"},
		{"zone not accepted", "X-Forwarded-For", proxyPeer, []string{"fe80::1%eth0"}, "refused"},

		{"Forwarded", "Forwarded", proxyPeer, []string{"for=203.0.113.5;proto=https;by=10.0.0.2"}, "203.0.113.5"},
		{"Forwarded, case and spaces", "Forwarded", proxyPeer, []string{"For = 203.0.113.5"}, "203.0.113.5"},
		{"Forwarded quoted IPv6 with a port", "Forwarded", proxyPeer, []string{`for="[2001:db8:cafe::17]:4711"`}, "2001:db8:cafe::17"},
		{"Forwarded chain", "Forwarded", proxyPeer, []string{"for=192.0.2.43, for=198.51.100.17;by=10.0.0.2, for=10.0.0.3"}, "198.51.100.17"},
		{"Forwarded comma inside quotes", "Forwarded", proxyPeer, []string{`for=10.0.0.9;x="a,b", for=203.0.113.5`}, "203.0.113.5"},
		{"Forwarded unknown", "Forwarded", proxyPeer, []string{"for=unknown"}, "refused"},
		{"Forwarded obfuscated", "Forwarded", proxyPeer, []string{"for=_hidden"}, "refused"},
		// A client's unterminated quote swallows the element the proxy
		// appended to the same line; the client is then unknown.
		{"Forwarded unterminated quote", "Forwarded", proxyPeer, []string{`for="10.1.2.3, for=203.0.113.9`}, "refused"},
		// An element without for= names no client; skipping it would read a
		// client's for= to its left.
		{"Forwarded without for", "Forwarded", proxyPeer, []string{"proto=https"}, "refused"},
		{"Forwarded proxy element without for", "Forwarded", proxyPeer, []string{"for=10.1.2.3, proto=https"}, "refused"},

		{"X-Real-IP", "X-Real-IP", proxyPeer, []string{"203.0.113.5"}, "203.0.113.5"},
		{"X-Real-IP last line wins", "X-Real-IP", proxyPeer, []string{"192.0.2.1", "203.0.113.5"}, "203.0.113.5"},
		{"X-Real-IP from an untrusted peer", "X-Real-IP", untrustedPeer, []string{"203.0.113.5"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testForwarded(t, tc.header)
			h := http.Header{}
			for _, v := range tc.values {
				h.Add(tc.header, v)
			}
			got, ok := f.client(tc.peer, h, nil)
			if tc.want == "refused" {
				if !ok || got.IsValid() {
					t.Errorf("client = %s (from header %v), want an unknown client, refused", got, ok)
				}
				return
			}
			if tc.want == "" {
				if ok || got != tc.peer {
					t.Errorf("client = %s (from header %v), want the peer %s", got, ok, tc.peer)
				}
				return
			}
			if !ok || got != netip.MustParseAddr(tc.want) {
				t.Errorf("client = %s (from header %v), want %s", got, ok, tc.want)
			}
		})
	}
}

// Only the configured header is read.
func TestForwarded_OtherHeaderIgnored(t *testing.T) {
	f := testForwarded(t, "X-Real-IP")
	h := http.Header{"X-Forwarded-For": {"203.0.113.5"}}
	if got, ok := f.client(proxyPeer, h, nil); ok || got != proxyPeer {
		t.Errorf("client = %s, want the peer: X-Forwarded-For is not the configured header", got)
	}
}

// A header stuffed with trusted addresses is read only maxForwardedHops
// deep.
func TestForwarded_HopsBounded(t *testing.T) {
	f := testForwarded(t, "X-Forwarded-For")
	hops := []string{"203.0.113.5"}
	for range 1000 {
		hops = append(hops, "10.0.0.2")
	}
	got, ok := f.client(proxyPeer, http.Header{"X-Forwarded-For": {strings.Join(hops, ",")}}, nil)
	if !ok || got != netip.MustParseAddr("10.0.0.2") {
		t.Errorf("client = %s (%v), want the trusted hop where the walk stopped", got, ok)
	}
}

func TestForwarded_Off(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.DoH.Forwarded.Enabled = false
	f := newForwarded(cfg)
	if f != nil {
		t.Fatal("built with enabled = false")
	}
	if got, ok := f.client(proxyPeer, http.Header{"X-Forwarded-For": {"203.0.113.5"}}, nil); ok || got != proxyPeer {
		t.Errorf("client = %s, want the peer", got)
	}
	if f.trusts(proxyPeer) {
		t.Error("a nil forwarded trusts a proxy")
	}
}

// dohFrom sends a DoH query for localhost. from peer with the given
// X-Forwarded-For value ("" = none).
func dohFrom(t *testing.T, h *Handler, peer, xff string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(localhostQuery(t)))
	req.RemoteAddr = peer
	req.Header.Set("Content-Type", "application/dns-message")
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	dohHandler(rec, req, h, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	return rec
}

// access_control applies to the client a trusted proxy names.
func TestForwarded_DoHAccessControl(t *testing.T) {
	h := securityHandler(config.DefaultConfig())
	for _, tc := range []struct {
		peer, xff string
		want      int
	}{
		{"127.0.0.1:5000", "10.1.2.3", http.StatusOK},           // private client via the proxy
		{"127.0.0.1:5000", "203.0.113.5", http.StatusForbidden}, // public client via the proxy
		{"[::1]:5000", "203.0.113.5", http.StatusForbidden},
		{"127.0.0.1:5000", "", http.StatusOK},               // the proxy itself
		{"192.168.1.50:5000", "203.0.113.5", http.StatusOK}, // untrusted peer: header ignored
		{"127.0.0.1:5000", "203.0.113.5, 10.1.2.3", http.StatusOK},
		{"127.0.0.1:5000", "10.1.2.3, 203.0.113.5", http.StatusForbidden},
		{"127.0.0.1:5000", "not-an-ip", http.StatusForbidden}, // unknown client: fail closed
	} {
		rec := dohFrom(t, h, tc.peer, tc.xff)
		if rec.Code != tc.want {
			t.Errorf("peer %s, X-Forwarded-For %q: HTTP %d, want %d", tc.peer, tc.xff, rec.Code, tc.want)
		}
		if rec.Code == http.StatusForbidden && rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("peer %s: 403 without Cache-Control: no-store", tc.peer)
		}
	}
}

// The rate limit counts each client behind the proxy on its own.
func TestForwarded_DoHRateLimitPerClient(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.RateLimit = limits(1, 1, 0)
	cfg.Downstream.RateLimit.Exempt = nil
	h := securityHandler(cfg)
	rcode := func(xff string) string {
		return dns.RcodeToString[parseReply(t, dohFrom(t, h, "127.0.0.1:5000", xff).Body.Bytes()).Rcode]
	}
	got := fmt.Sprint(rcode("10.1.2.3"), rcode("10.1.2.3"), rcode("10.1.2.4"), rcode("10.1.2.4"))
	if got != "NOERRORREFUSEDNOERRORREFUSED" {
		t.Errorf("rcodes %s, want each client limited on its own", got)
	}
}

// Trusted proxies have no per-address connection cap on the DoH listener,
// where all their clients arrive from their address, and keep it on the
// others.
func TestForwarded_ProxyConnectionCap(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.Limits.MaxConnectionsPerIP = 2
	f := newForwarded(cfg)
	l := newConnLimiter(cfg, newAccessList(cfg), nil)
	doh := func(ip netip.Addr) bool { return l.take(ip, f.trusts(ip)) }
	for i := range 10 {
		if !doh(proxyPeer) {
			t.Fatalf("DoH connection %d from a trusted proxy refused", i+1)
		}
	}
	other := netip.MustParseAddr("127.0.0.2")
	if !l.take(other, false) || !l.take(other, false) || l.take(other, false) {
		t.Error("the per-address cap does not hold for a trusted proxy on another listener")
	}
	client := netip.MustParseAddr("10.9.9.9")
	if !doh(client) || !doh(client) || doh(client) {
		t.Error("the per-address cap does not hold for an ordinary client on the DoH listener")
	}
}

// A client outside access_control cannot get in by breaking the header its
// proxy appends to: with header = "Forwarded", an unterminated quote it
// sends swallows the element the proxy adds to the same line, and the
// request is refused rather than served as the proxy.
func TestForwarded_DoHBrokenHeaderFailsClosed(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Downstream.DoH.Forwarded.Header = config.HeaderForwarded
	h := securityHandler(cfg)
	for _, fwd := range []string{
		`for="10.1.2.3, for=203.0.113.9`, // the client's quote, then the proxy's element
		`for=unknown`,
		`proto=https`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(localhostQuery(t)))
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Forwarded", fwd)
		rec := httptest.NewRecorder()
		dohHandler(rec, req, h, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
		if rec.Code != http.StatusForbidden {
			t.Errorf("Forwarded %q: HTTP %d, want 403", fwd, rec.Code)
		}
	}
}
