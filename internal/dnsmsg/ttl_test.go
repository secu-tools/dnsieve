// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

func ttlA(name string, ttl uint32) *dns.A {
	return &dns.A{
		Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: ttl},
		A:   rdata.A{Addr: netip.MustParseAddr("1.2.3.4")},
	}
}

func ttlSOA(ttl, minimum uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: ttl},
		SOA: rdata.SOA{Ns: "ns1.example.com.", Mbox: "admin.example.com.", Serial: 1, Minttl: minimum},
	}
}

func TestApplyClientTTLs_FloorRaisesShortTTLs(t *testing.T) {
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{ttlA("a.example.com.", 5), ttlA("b.example.com.", 86400)}
	msg.Extra = []dns.RR{ttlA("ns.example.com.", 2)}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 600})
	for i, want := range []uint32{600, 86400} {
		if got := msg.Answer[i].Header().TTL; got != want {
			t.Errorf("Answer[%d] TTL = %d, want %d", i, got, want)
		}
	}
	if got := msg.Extra[0].Header().TTL; got != 600 {
		t.Errorf("Extra TTL = %d, want 600", got)
	}
}

func TestApplyClientTTLs_ZeroPolicyChangesNothing(t *testing.T) {
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{ttlA("a.example.com.", 0)}
	msg.Ns = []dns.RR{ttlSOA(30, 20)}
	ApplyClientTTLs(msg, ClientTTLPolicy{RaiseMinimum: true})
	if msg.Answer[0].Header().TTL != 0 {
		t.Errorf("answer TTL changed to %d", msg.Answer[0].Header().TTL)
	}
	soa := msg.Ns[0].(*dns.SOA)
	if soa.Hdr.TTL != 30 || soa.Minttl != 20 {
		t.Errorf("SOA changed to TTL=%d MINIMUM=%d", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestApplyClientTTLs_NegativeSOA(t *testing.T) {
	msg := new(dns.Msg)
	msg.Rcode = dns.RcodeNameError
	msg.Ns = []dns.RR{ttlSOA(60, 60)}
	ApplyClientTTLs(msg, ClientTTLPolicy{NegMin: 600, RaiseMinimum: true})
	soa := msg.Ns[0].(*dns.SOA)
	if soa.Hdr.TTL != 600 || soa.Minttl != 600 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 600/600", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestApplyClientTTLs_NegativeSOAWithoutRaiseMinimum(t *testing.T) {
	msg := new(dns.Msg)
	msg.Ns = []dns.RR{ttlSOA(60, 60)}
	ApplyClientTTLs(msg, ClientTTLPolicy{NegMin: 600})
	soa := msg.Ns[0].(*dns.SOA)
	if soa.Hdr.TTL != 600 || soa.Minttl != 60 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 600/60", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestApplyClientTTLs_NeverLowers(t *testing.T) {
	msg := new(dns.Msg)
	msg.Ns = []dns.RR{ttlSOA(3600, 7200)}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 60, NegMin: 600, RaiseMinimum: true})
	soa := msg.Ns[0].(*dns.SOA)
	if soa.Hdr.TTL != 3600 || soa.Minttl != 7200 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 3600/7200", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestApplyClientTTLs_FloorAboveNegMin(t *testing.T) {
	msg := new(dns.Msg)
	msg.Ns = []dns.RR{ttlSOA(60, 60)}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 1200, NegMin: 600, RaiseMinimum: true})
	soa := msg.Ns[0].(*dns.SOA)
	if soa.Hdr.TTL != 1200 || soa.Minttl != 600 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 1200/600", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestApplyClientTTLs_AnswerSOAOnlyGetsFloor(t *testing.T) {
	// An SOA query's answer is data, not a negative answer.
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{ttlSOA(60, 60)}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 120, NegMin: 600, RaiseMinimum: true})
	soa := msg.Answer[0].(*dns.SOA)
	if soa.Hdr.TTL != 120 || soa.Minttl != 60 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 120/60", soa.Hdr.TTL, soa.Minttl)
	}
}

func TestApplyClientTTLs_NonSOAAuthorityOnlyGetsFloor(t *testing.T) {
	msg := new(dns.Msg)
	msg.Ns = []dns.RR{&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 30}, NS: rdata.NS{Ns: "ns1.example.com."}}}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 100, NegMin: 600})
	if got := msg.Ns[0].Header().TTL; got != 100 {
		t.Errorf("NS TTL = %d, want 100", got)
	}
}

func TestApplyClientTTLs_SkipsOPT(t *testing.T) {
	msg := new(dns.Msg)
	opt := &dns.OPT{Hdr: dns.Header{Name: ".", TTL: 0}}
	msg.Extra = []dns.RR{opt}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 600})
	if opt.Hdr.TTL != 0 {
		t.Errorf("OPT TTL field changed to %d; it holds the extended rcode and flags", opt.Hdr.TTL)
	}
}

func TestApplyClientTTLs_NilSafe(t *testing.T) {
	ApplyClientTTLs(nil, ClientTTLPolicy{Floor: 600})
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{nil}
	ApplyClientTTLs(msg, ClientTTLPolicy{Floor: 600})
}

func TestCapTTLs(t *testing.T) {
	msg := new(dns.Msg)
	opt := &dns.OPT{Hdr: dns.Header{Name: ".", TTL: 32768}}
	msg.Answer = []dns.RR{ttlA("a.example.com.", 86400), ttlA("b.example.com.", 5), ttlA("c.example.com.", 0)}
	msg.Ns = []dns.RR{ttlSOA(300, 900)}
	msg.Extra = []dns.RR{ttlA("ns.example.com.", 31), opt}
	CapTTLs(msg, 30)
	for i, want := range []uint32{30, 5, 0} {
		if got := msg.Answer[i].Header().TTL; got != want {
			t.Errorf("answer %d TTL = %d, want %d", i, got, want)
		}
	}
	if soa := msg.Ns[0].(*dns.SOA); soa.Hdr.TTL != 30 || soa.Minttl != 900 {
		t.Errorf("SOA TTL=%d MINIMUM=%d, want 30/900", soa.Hdr.TTL, soa.Minttl)
	}
	if got := msg.Extra[0].Header().TTL; got != 30 {
		t.Errorf("additional TTL = %d, want 30", got)
	}
	if opt.Hdr.TTL != 32768 {
		t.Errorf("OPT TTL field changed to %d; it holds the extended rcode and flags", opt.Hdr.TTL)
	}
}

func TestLowestTTL(t *testing.T) {
	if _, ok := LowestTTL(nil); ok {
		t.Error("LowestTTL(nil) reported a TTL")
	}
	msg := new(dns.Msg)
	msg.Extra = []dns.RR{ttlA("ns.example.com.", 1)}
	if _, ok := LowestTTL(msg); ok {
		t.Error("LowestTTL counted the additional section")
	}
	msg.Answer = []dns.RR{ttlA("a.example.com.", 900)}
	msg.Ns = []dns.RR{ttlSOA(300, 60)}
	if got, ok := LowestTTL(msg); !ok || got != 300 {
		t.Errorf("LowestTTL = %d, %v; want 300, true", got, ok)
	}
	msg.Answer[0].Header().TTL = 0
	if got, ok := LowestTTL(msg); !ok || got != 0 {
		t.Errorf("LowestTTL = %d, %v; want 0, true", got, ok)
	}
}

func TestMakeBlockedResponse_CustomTTL(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp := MakeBlockedResponse(makeQuery("ads.example.com", qtype), BlockReply{Mode: BlockingModeNull, TTL: 300}, "")
		if len(resp.Answer) != 1 || resp.Answer[0].Header().TTL != 300 {
			t.Errorf("%s: answer = %v, want one record with TTL 300", dns.TypeToString[qtype], resp.Answer)
		}
	}
	for _, mode := range []string{BlockingModeNXDomain, BlockingModeNODATA} {
		resp := MakeBlockedResponse(makeQuery("ads.example.com", dns.TypeA), BlockReply{Mode: mode, TTL: 300}, "")
		soa, ok := resp.Ns[0].(*dns.SOA)
		if !ok || soa.Hdr.TTL != 300 || soa.Minttl != 300 {
			t.Errorf("%s: SOA = %v, want TTL and MINIMUM 300", mode, resp.Ns)
		}
	}
	if resp := MakeBlockedResponse(makeQuery("ads.example.com", dns.TypeA), BlockReply{Mode: BlockingModeNull, TTL: 0}, ""); resp.Answer[0].Header().TTL != 0 {
		t.Errorf("TTL 0 became %d", resp.Answer[0].Header().TTL)
	}
}

func TestDefaultBlockedTTL(t *testing.T) {
	if DefaultBlockedTTL != 86400 {
		t.Errorf("DefaultBlockedTTL = %d, want 86400", DefaultBlockedTTL)
	}
}
