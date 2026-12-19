// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// pollutedAnswer answers q truthfully and adds records that do not belong
// to it: an address of another name in each section, as a poisoning
// attempt aimed at a downstream cache would.
func pollutedAnswer(q *dns.Msg) *dns.Msg {
	resp := makeNormalResp(q)
	resp.RecursionAvailable = true
	foreign := func() dns.RR {
		return &dns.A{Hdr: dns.Header{Name: "bank.example.net.", Class: dns.ClassINET, TTL: 86400},
			A: rdata.A{Addr: netip.MustParseAddr("203.0.113.66")}}
	}
	resp.Answer = append(resp.Answer, foreign())
	resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: "example.net.", Class: dns.ClassINET, TTL: 86400},
		NS: rdata.NS{Ns: "ns.evil.example."}})
	resp.Extra = append(resp.Extra, foreign())
	return resp
}

func answerNames(m *dns.Msg) []string {
	var out []string
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			out = append(out, rr.Header().Name)
		}
	}
	return out
}

// The client, and the cache, get the answer without the foreign records.
func TestScrubResponses_ClientAndCache(t *testing.T) {
	up := &recordingUpstream{answer: pollutedAnswer}
	h := newRecordingHandler(t, nil, up)
	q := makeQuery("www.example.com", dns.TypeA)
	for i, want := range []string{"upstream", "cache"} {
		resp := h.HandleQuery(context.Background(), q)
		if got := answerNames(resp); len(got) != 1 || got[0] != "www.example.com." {
			t.Errorf("reply %d (%s): records at %v, want only www.example.com.", i, want, got)
		}
	}
	if n := len(up.sent()); n != 1 {
		t.Errorf("upstream asked %d times, want once", n)
	}
	e, _ := h.cache.Get(q)
	if e == nil {
		t.Fatal("answer not cached")
	}
	m := dnsmsg.UnpackCopy(e.Data)
	if m == nil || len(answerNames(m)) != 1 {
		t.Errorf("cached message %v, want only the answer", m)
	}
}

// scrub_responses = false passes the upstream answer on whole.
func TestScrubResponses_Off(t *testing.T) {
	h := newRecordingHandler(t, func(c *config.Config) { c.QueryHandling.ScrubResponses = false },
		&recordingUpstream{answer: pollutedAnswer})
	resp := h.HandleQuery(context.Background(), makeQuery("www.example.com", dns.TypeA))
	if got := answerNames(resp); len(got) != 4 {
		t.Errorf("records at %v, want all four", got)
	}
}

// The whitelist resolver's answers are scrubbed too.
func TestScrubResponses_Whitelist(t *testing.T) {
	q := makeQuery("good.example.com", dns.TypeA)
	h := newTestHandlerWithWhitelistAndUpstream(t, []string{"good.example.com"}, pollutedAnswer(q), makeNormalResp(q))
	resp := h.HandleQuery(context.Background(), q)
	if got := answerNames(resp); len(got) != 1 || got[0] != "good.example.com." {
		t.Errorf("records at %v, want only good.example.com.", got)
	}
}

// A whitelist answer is prepared as an upstream one is: an answer through a
// DNAME without the CNAME it implies gets that CNAME (RFC 6672), so the
// scrub follows the chain and keeps the target's address.
func TestScrubResponses_WhitelistDNAME(t *testing.T) {
	q := makeQuery("www.old.example.com", dns.TypeA)
	wl := dnsmsg.NewReply(q)
	wl.RecursionAvailable = true
	wl.Answer = []dns.RR{
		&dns.DNAME{Hdr: dns.Header{Name: "old.example.com.", Class: dns.ClassINET, TTL: 300},
			DNAME: rdata.DNAME{Target: "new.example.com."}},
		&dns.A{Hdr: dns.Header{Name: "www.new.example.com.", Class: dns.ClassINET, TTL: 300},
			A: rdata.A{Addr: netip.MustParseAddr("192.0.2.80")}},
	}
	h := newTestHandlerWithWhitelistAndUpstream(t, []string{"*.old.example.com"}, wl, makeNormalResp(q))
	resp := h.HandleQuery(context.Background(), q)
	var types []string
	for _, rr := range resp.Answer {
		types = append(types, dns.TypeToString[dns.RRToType(rr)])
	}
	if strings.Join(types, " ") != "DNAME CNAME A" {
		t.Errorf("answer types %v, want DNAME, the synthesized CNAME and the target's A", types)
	}
}
