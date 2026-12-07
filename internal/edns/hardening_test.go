// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package edns

import (
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

// TestPrepareUpstreamQuery_HeaderNotClientControlled pins that the upstream
// header is built by the proxy. Cached answers are shared by every client, so
// a header bit that changes what the upstream returns (an opcode such as
// NOTIFY, RD=0, or extra EDNS flags) must not come from the client. Only the
// DNSSEC intent bits CD and AD are passed on; CD is part of the cache key.
func TestPrepareUpstreamQuery_HeaderNotClientControlled(t *testing.T) {
	m := NewMiddleware(defaultTestConfig())

	q := makeQuery("example.com.", dns.TypeA)
	q.Opcode = dns.OpcodeNotify
	q.RecursionDesired = false
	q.CheckingDisabled = true
	q.AuthenticatedData = true
	q.Authoritative = true
	q.Zero = true
	q.UDPSize = 4096
	q.Version = 1
	q.Flags = 0x1
	q.CompactAnswers = true
	q.Delegation = true

	out := m.PrepareUpstreamQuery(q, "upstream1", TransportUDP)

	if out.Opcode != dns.OpcodeQuery {
		t.Errorf("Opcode = %d, want QUERY", out.Opcode)
	}
	if !out.RecursionDesired {
		t.Error("RD must always be set upstream")
	}
	if !out.CheckingDisabled || !out.AuthenticatedData {
		t.Errorf("CD/AD = %v/%v, want the client's true/true", out.CheckingDisabled, out.AuthenticatedData)
	}
	if out.Authoritative || out.Zero {
		t.Error("AA and Z must not be copied from the client")
	}
	if out.Version != 0 || out.Flags != 0 || out.CompactAnswers || out.Delegation {
		t.Errorf("client EDNS header fields leaked: version=%d flags=%#x co=%v de=%v",
			out.Version, out.Flags, out.CompactAnswers, out.Delegation)
	}
	if out.ID == q.ID && q.ID != 0 {
		t.Error("upstream ID must not be the client's")
	}
	// The client's own query must be left untouched.
	if q.Opcode != dns.OpcodeNotify || q.RecursionDesired {
		t.Error("PrepareUpstreamQuery modified the client's query")
	}
}

// TestNSID_SubstituteStripsUpstreamOption pins that in substitute mode an
// upstream NSID is dropped rather than rewritten: HandleNSIDSubstitute adds
// the proxy's own option for clients that asked, and keeping the upstream one
// as well gave those clients two.
func TestNSID_SubstituteStripsUpstreamOption(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.NSID.Mode = "substitute"
	cfg.Privacy.NSID.Value = "dnsieve-01"
	m := NewMiddleware(cfg)

	resp := new(dns.Msg)
	resp.Pseudo = append(resp.Pseudo, &dns.NSID{Nsid: "6162"})
	m.ProcessUpstreamResponse(resp)
	if findPseudoType[*dns.NSID](resp) != nil {
		t.Fatal("upstream NSID must be stripped in substitute mode")
	}

	m.HandleNSIDSubstitute(makeQueryWithNSID("example.com.", dns.TypeA), resp)
	n := 0
	for _, rr := range resp.Pseudo {
		if _, ok := rr.(*dns.NSID); ok {
			n++
		}
	}
	if n != 1 {
		t.Errorf("client that asked for NSID got %d options, want 1", n)
	}
}

// TestPrepareClientResponse_NonEDNSClientGetsNoOPT pins RFC 6891: no OPT in
// the reply to a query without one. The library emits an OPT whenever any
// EDNS header field is set, not only UDPSize and DO.
func TestPrepareClientResponse_NonEDNSClientGetsNoOPT(t *testing.T) {
	m := NewMiddleware(defaultTestConfig())
	resp := new(dns.Msg)
	resp.Response = true
	resp.Question = makeQuery("example.com.", dns.TypeA).Question
	resp.UDPSize = 1232
	resp.Security = true
	resp.CompactAnswers = true
	resp.Delegation = true
	resp.Flags = 0x1
	resp.Version = 1

	m.PrepareClientResponse(resp, TransportUDP, false, false)

	if err := resp.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	got := new(dns.Msg)
	got.Data = resp.Data
	if err := got.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if got.UDPSize != 0 {
		t.Errorf("reply to a non-EDNS client carries an OPT record (UDPSize=%d)", got.UDPSize)
	}
}

// TestSynthesizeDNAME_ASCIIOnlyNameMatch pins RFC 4343: names compare
// case-insensitively over ASCII only. strings.ToLower folds U+212A KELVIN
// SIGN to 'k', which made "x.ban\u212a.com." match a DNAME owned by
// "bank.com." and get a CNAME into the DNAME target synthesized for it.
func TestSynthesizeDNAME_ASCIIOnlyNameMatch(t *testing.T) {
	dname := &dns.DNAME{
		Hdr:   dns.Header{Name: "bank.com.", Class: dns.ClassINET, TTL: 300},
		DNAME: rdata.DNAME{Target: "attacker.net."},
	}

	q := makeQuery("x.ban\u212a.com.", dns.TypeA)
	resp := &dns.Msg{Answer: []dns.RR{dname}}
	SynthesizeDNAME(q, resp)
	if len(resp.Answer) != 1 {
		t.Errorf("a non-ASCII look-alike name must not match the DNAME owner, got %d answers", len(resp.Answer))
	}

	// An ASCII case difference must still match.
	q = makeQuery("x.BANK.com.", dns.TypeA)
	resp = &dns.Msg{Answer: []dns.RR{dname}}
	SynthesizeDNAME(q, resp)
	if len(resp.Answer) != 2 {
		t.Fatalf("expected the DNAME plus a synthesized CNAME, got %d answers", len(resp.Answer))
	}
	if c, ok := resp.Answer[1].(*dns.CNAME); !ok || c.Target != "x.attacker.net." {
		t.Errorf("synthesized record = %v, want CNAME to x.attacker.net.", resp.Answer[1])
	}
}
