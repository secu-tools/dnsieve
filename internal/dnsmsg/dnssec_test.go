// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"net/netip"
	"slices"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

func sigRR(name string, covered uint16) dns.RR {
	return &dns.RRSIG{
		Hdr:   dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
		RRSIG: rdata.RRSIG{TypeCovered: covered, Algorithm: 8, Labels: 2, OrigTTL: 300, SignerName: "example.com."},
	}
}

func types(rrs []dns.RR) []uint16 {
	out := make([]uint16, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, dns.RRToType(rr))
	}
	return out
}

func signedReply() *dns.Msg {
	m := new(dns.Msg)
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}},
		sigRR("example.com.", dns.TypeA),
		&dns.DNSKEY{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, DNSKEY: rdata.DNSKEY{Flags: 257, Protocol: 3, Algorithm: 8, PublicKey: "AwEAAQ=="}},
		&dns.DS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, DS: rdata.DS{KeyTag: 1, Algorithm: 8, DigestType: 2, Digest: "abcd"}},
	}
	m.Ns = []dns.RR{
		&dns.NSEC{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, NSEC: rdata.NSEC{NextDomain: "z.example.com."}},
		sigRR("example.com.", dns.TypeNSEC),
		&dns.NSEC3{Hdr: dns.Header{Name: "abc.example.com.", Class: dns.ClassINET, TTL: 300}, NSEC3: rdata.NSEC3{Hash: 1, NextDomain: "abc"}},
		&dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, SOA: rdata.SOA{Ns: "ns.example.com.", Mbox: "h.example.com.", Minttl: 300}},
	}
	m.Extra = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "ns.example.com.", Class: dns.ClassINET, TTL: 300}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.53")}},
		sigRR("ns.example.com.", dns.TypeA),
		&dns.DNSKEY{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, DNSKEY: rdata.DNSKEY{Flags: 256, Protocol: 3, Algorithm: 8, PublicKey: "AwEAAQ=="}},
	}
	return m
}

func TestStripDNSSEC_RemovesAuthTypesKeepsData(t *testing.T) {
	m := signedReply()
	StripDNSSEC(m, dns.TypeA)
	if got := types(m.Answer); !slices.Equal(got, []uint16{dns.TypeA, dns.TypeDS}) {
		t.Errorf("Answer types = %v, want A and DS (DS is parent-zone data)", got)
	}
	if got := types(m.Ns); !slices.Equal(got, []uint16{dns.TypeSOA}) {
		t.Errorf("Authority types = %v, want SOA only", got)
	}
	if got := types(m.Extra); !slices.Equal(got, []uint16{dns.TypeA}) {
		t.Errorf("Additional types = %v, want the glue A only", got)
	}
}

func TestStripDNSSEC_KeepsTheQueriedTypeInAnswer(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeRRSIG, dns.TypeDNSKEY} {
		m := signedReply()
		StripDNSSEC(m, qtype)
		found := false
		for _, rr := range m.Answer {
			if dns.RRToType(rr) == qtype {
				found = true
			}
		}
		if !found {
			t.Errorf("qtype %d: the queried type was stripped from Answer", qtype)
		}
		for _, rr := range append(append([]dns.RR{}, m.Ns...), m.Extra...) {
			if isDNSSECAuthType(dns.RRToType(rr)) {
				t.Errorf("qtype %d: Authority or Additional kept %d", qtype, dns.RRToType(rr))
			}
		}
	}
}

func TestStripDNSSEC_DoesNotWriteIntoSharedSlices(t *testing.T) {
	m := signedReply()
	answer, ns, extra := m.Answer, m.Ns, m.Extra
	before := types(answer)
	StripDNSSEC(m, dns.TypeA)
	if got := types(answer); !slices.Equal(got, before) {
		t.Errorf("the original Answer slice changed: %v, was %v", got, before)
	}
	if len(ns) != 4 || dns.RRToType(ns[0]) != dns.TypeNSEC {
		t.Error("the original Authority slice changed")
	}
	if got := types(extra); !slices.Equal(got, []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeDNSKEY}) {
		t.Errorf("the original Additional slice changed: %v", got)
	}
}

func TestStripDNSSEC_UnchangedWithoutDNSSEC(t *testing.T) {
	m := new(dns.Msg)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: "a.", Class: dns.ClassINET}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}}}
	answer := m.Answer
	StripDNSSEC(m, dns.TypeA)
	if &m.Answer[0] != &answer[0] {
		t.Error("a reply without DNSSEC records should keep its slices")
	}
	StripDNSSEC(nil, dns.TypeA) // must not panic
}
