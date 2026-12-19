// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
)

func anyUpstream() *recordingUpstream {
	return &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg { return makeNormalResp(q) }}
}

func anyQuery(name string) *dns.Msg { return makeQuery(name, dns.TypeANY) }

// viaTransport returns ctx with the client metadata a listener attaches.
func viaTransport(udp bool) context.Context {
	return WithClientMeta(context.Background(), &ClientMeta{IP: "192.0.2.7", Protocol: "plain", UDP: udp})
}

// checkMinimalANY asserts the RFC 8482 section 4.2 answer.
func checkMinimalANY(t *testing.T, resp *dns.Msg, name string, ttl uint32) {
	t.Helper()
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("reply %v, want NOERROR with one record", resp)
	}
	h, ok := resp.Answer[0].(*dns.HINFO)
	if !ok {
		t.Fatalf("answer %v, want HINFO", resp.Answer[0])
	}
	if h.Cpu != "RFC8482" || h.Os != "" {
		t.Errorf("HINFO %q %q, want \"RFC8482\" and an empty OS (RFC 8482 s4.2)", h.Cpu, h.Os)
	}
	if h.Hdr.Name != name || h.Hdr.Class != dns.ClassINET || h.Hdr.TTL != ttl {
		t.Errorf("HINFO owner=%s class=%d ttl=%d, want %s IN %d", h.Hdr.Name, h.Hdr.Class, h.Hdr.TTL, name, ttl)
	}
	if !resp.Response || !resp.RecursionAvailable {
		t.Errorf("QR=%v RA=%v, want both set", resp.Response, resp.RecursionAvailable)
	}
}

func TestMinimalANY_Modes(t *testing.T) {
	for _, tc := range []struct {
		mode     string
		udp      bool
		upstream bool // the query is sent upstream
	}{
		{config.ANYMinimal, true, false},
		{config.ANYMinimal, false, false},
		{config.ANYMinimalUDP, true, false},
		{config.ANYMinimalUDP, false, true},
		{config.ANYForward, true, true},
		{config.ANYForward, false, true},
	} {
		name := tc.mode + map[bool]string{true: " udp", false: " stream"}[tc.udp]
		t.Run(name, func(t *testing.T) {
			up := anyUpstream()
			h := newRecordingHandler(t, func(c *config.Config) { c.QueryHandling.ANYQueries = tc.mode }, up)
			resp := h.HandleQuery(viaTransport(tc.udp), anyQuery("example.com."))
			if sent := len(up.sent()); (sent > 0) != tc.upstream {
				t.Fatalf("upstream queries = %d, want sent=%v", sent, tc.upstream)
			}
			if !tc.upstream {
				checkMinimalANY(t, resp, "example.com.", 3600)
			}
		})
	}
}

// Only class IN is answered minimally: a QCLASS of ANY would put a record of
// class ANY in the answer, which is not valid.
func TestMinimalANY_ClassINOnly(t *testing.T) {
	for _, class := range []uint16{dns.ClassANY, dns.ClassCHAOS} {
		up := anyUpstream()
		h := newRecordingHandler(t, nil, up)
		q := anyQuery("example.com.")
		q.Question[0].Header().Class = class
		resp := h.HandleQuery(viaTransport(true), q)
		for _, rr := range resp.Answer {
			if _, ok := rr.(*dns.HINFO); ok {
				t.Errorf("class %d: answered with a synthesized HINFO", class)
			}
		}
	}
}

func TestMinimalANY_TTLAndCase(t *testing.T) {
	h := newRecordingHandler(t, func(c *config.Config) { c.QueryHandling.ANYTTL = 120 }, anyUpstream())
	// The owner is the question as the client spelled it (DNS 0x20).
	q := anyQuery("ExAmple.COM.")
	q.ID = 0x4242
	resp := h.HandleQuery(viaTransport(true), q)
	checkMinimalANY(t, resp, "ExAmple.COM.", 120)
	if resp.ID != 0x4242 {
		t.Errorf("ID %#x, want the query's", resp.ID)
	}
}

// Other types are untouched, and no ANY answer is cached: a later query of
// the name is resolved as usual.
func TestMinimalANY_OnlyANYAndNotCached(t *testing.T) {
	up := anyUpstream()
	h := newRecordingHandler(t, nil, up)
	_ = h.HandleQuery(viaTransport(true), anyQuery("example.com."))
	resp := h.HandleQuery(viaTransport(true), makeQuery("example.com.", dns.TypeA))
	if len(up.sent()) != 1 || resp == nil || len(resp.Answer) == 0 || dns.RRToType(resp.Answer[0]) != dns.TypeA {
		t.Fatalf("A query: upstream queries=%d reply=%v, want it resolved upstream", len(up.sent()), resp)
	}
	if e, _ := h.cache.Get(anyQuery("example.com.")); e != nil {
		t.Error("the ANY answer was cached")
	}
}

// A blacklisted name gets the blocked reply for ANY as for every other type;
// a whitelisted one, listed in both, gets the minimal answer.
func TestMinimalANY_BlacklistFirst(t *testing.T) {
	h := newRecordingHandler(t, nil, anyUpstream())
	h.blacklist = testDomainList(t, []string{"ads.example.com"})
	resp := h.HandleQuery(viaTransport(true), anyQuery("ads.example.com."))
	if resp == nil || len(resp.Answer) != 0 && dns.RRToType(resp.Answer[0]) == dns.TypeHINFO {
		t.Fatalf("blacklisted name: reply %v, want the blocked reply", resp)
	}
	want := dnsmsg.MakeBlockedResponse(anyQuery("ads.example.com."), h.cfg.Blocking.Reply(clientBlockedTTL(h.cfg)), "local-blacklist")
	if resp.Rcode != want.Rcode || len(resp.Answer) != len(want.Answer) {
		t.Errorf("rcode=%s answers=%d, want the blocked reply's rcode=%s answers=%d",
			dns.RcodeToString[resp.Rcode], len(resp.Answer), dns.RcodeToString[want.Rcode], len(want.Answer))
	}
	checkMinimalANY(t, h.HandleQuery(viaTransport(true), anyQuery("example.com.")), "example.com.", 3600)
}

// The answer goes through the client reply path like any other: an EDNS
// client gets an OPT record, and it fits any UDP buffer.
func TestMinimalANY_ClientReply(t *testing.T) {
	h := newRecordingHandler(t, nil, anyUpstream())
	q := anyQuery("example.com.")
	q.UDPSize = 1232
	q.Security = true
	resp := h.HandleQuery(viaTransport(true), q)
	h.prepareClientResponse(q, resp, edns.TransportUDP)
	if !edns.ClientHasEDNS(resp) {
		t.Error("no OPT record for an EDNS client")
	}
	if err := resp.Pack(); err != nil {
		t.Fatal(err)
	}
	if n := len(dnsmsg.Wire(resp)); n > 512 {
		t.Errorf("reply of %d octets, want a minimal one", n)
	}
}

// A name the upstreams blocked for another record type
// (blocking.block_all_types) gets the blocked reply for ANY too.
func TestMinimalANY_NameBlockFirst(t *testing.T) {
	h := newRecordingHandler(t, nil, anyUpstream())
	if !h.cache.PutBlockedName(makeQuery("ads.example.com.", dns.TypeA), "upstream") {
		t.Fatal("name block not stored")
	}
	resp := h.HandleQuery(viaTransport(true), anyQuery("ads.example.com."))
	// "null" mode answers a type other than A and AAAA with NODATA.
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Errorf("reply %v, want the blocked reply (NODATA)", resp)
	}
}
