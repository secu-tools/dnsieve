// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

// dnsieve-cfw checks the same values in test/unit/settle_ttls.test.js.
func TestSettleTTLs(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		answer, soa, minimum, age uint32
		wantAnswer, wantSOA       uint32
	}{
		{"nothing to do", 300, 60, 60, 0, 300, 60},
		{"SOA above MINIMUM", 300, 7200, 60, 0, 300, 60},
		{"SOA below MINIMUM", 300, 60, 7200, 0, 300, 60},
		{"age", 300, 600, 600, 240, 60, 360},
		{"age above the TTL", 300, 600, 600, 500, 0, 100},
		{"MINIMUM before age", 300, 7200, 60, 100, 200, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			soa := func() *dns.SOA {
				return &dns.SOA{Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: tc.soa}, SOA: rdata.SOA{Ns: "ns.example.", Mbox: "h.example.", Minttl: tc.minimum}}
			}
			a := &dns.A{Hdr: dns.Header{Name: "example.", Class: dns.ClassINET, TTL: tc.answer}}
			extra := &dns.A{Hdr: dns.Header{Name: "ns.example.", Class: dns.ClassINET, TTL: tc.answer}}
			auth, asked := soa(), soa()
			SettleTTLs(&dns.Msg{Answer: []dns.RR{a, asked}, Ns: []dns.RR{auth}, Extra: []dns.RR{extra}}, tc.age)
			if a.Hdr.TTL != tc.wantAnswer || extra.Hdr.TTL != tc.wantAnswer || auth.Hdr.TTL != tc.wantSOA {
				t.Errorf("answer %d additional %d SOA %d, want %d %d %d", a.Hdr.TTL, extra.Hdr.TTL, auth.Hdr.TTL, tc.wantAnswer, tc.wantAnswer, tc.wantSOA)
			}
			// An SOA that was asked for is an answer like any other.
			if want := tc.soa - min(tc.soa, tc.age); asked.Hdr.TTL != want {
				t.Errorf("SOA in the answer %d, want %d", asked.Hdr.TTL, want)
			}
			if auth.Minttl != tc.minimum {
				t.Errorf("MINIMUM changed to %d", auth.Minttl)
			}
		})
	}
}
