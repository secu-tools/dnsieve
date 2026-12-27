// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
)

// -- RFC 7873: DNS Cookies --

const (
	clientCookie = "0123456789abcdef"
	serverCookie = "fedcba9876543210"
)

// cookieUpstream returns the client cookie with a server cookie after it.
func cookieUpstream(q *dns.Msg, network string) *dns.Msg {
	resp := answers(hostA)(q, network)
	if o := option[*dns.COOKIE](q); o != nil && len(o.Cookie) >= 16 {
		resp.Pseudo = append(resp.Pseudo, &dns.COOKIE{Cookie: o.Cookie[:16] + serverCookie})
	}
	return resp
}

// TestRFC7873_S5_OwnCookie: DNSieve is a client of its upstream: it sends a
// cookie of its own, never its client's, and from then on the server cookie it
// was given (section 5.1). Its clients see none of it.
func TestRFC7873_S5_OwnCookie(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, cookieUpstream, func(c *config.Config) { c.Cache.Enabled = false })
	for range 2 {
		m := exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA, &dns.COOKIE{Cookie: clientCookie}))
		wantAnswer(t, m, hostA)
		if o := option[*dns.COOKIE](m); o != nil {
			t.Errorf("reply carries cookie %s", o.Cookie)
		}
	}
	qs := up.Queries()
	if len(qs) != 2 {
		t.Fatalf("%d upstream queries, want 2", len(qs))
	}
	first, second := option[*dns.COOKIE](qs[0].Msg), option[*dns.COOKIE](qs[1].Msg)
	if first == nil || second == nil {
		t.Fatalf("upstream cookies %v and %v, want one in each query", first, second)
	}
	if len(first.Cookie) != 16 || strings.HasPrefix(first.Cookie, clientCookie) {
		t.Errorf("first query: cookie %s, want 8 octets that are not the client's", first.Cookie)
	}
	if second.Cookie != first.Cookie+serverCookie {
		t.Errorf("second query: cookie %s, want %s", second.Cookie, first.Cookie+serverCookie)
	}
}

// TestRFC7873_S5_3_WrongCookie: a reply with another client cookie was not made
// for this query and is discarded (section 5.3).
func TestRFC7873_S5_3_WrongCookie(t *testing.T) {
	t.Parallel()
	addr, _ := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
		resp := answers(hostA)(q, network)
		resp.Pseudo = append(resp.Pseudo, &dns.COOKIE{Cookie: clientCookie + serverCookie})
		return resp
	}, func(c *config.Config) { c.UpstreamSettings.TimeoutMS = 500 })
	if m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA)); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode %s, want SERVFAIL", dns.RcodeToString[m.Rcode])
	}
}

// TestRFC7873_StripMode: no cookies either way.
func TestRFC7873_StripMode(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, cookieUpstream, func(c *config.Config) { c.Privacy.Cookies.Mode = "strip" })
	m := exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA, &dns.COOKIE{Cookie: clientCookie}))
	wantAnswer(t, m, hostA)
	if option[*dns.COOKIE](m) != nil || option[*dns.COOKIE](lastQuery(t, up).Msg) != nil {
		t.Error("a cookie was sent in strip mode")
	}
}
