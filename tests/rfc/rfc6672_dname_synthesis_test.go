// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 6672: DNAME Redirection --

const (
	dname      = "old.example. 300 IN DNAME new.example."
	dnameCNAME = "www.old.example. 300 IN CNAME www.new.example."
	dnameHost  = "www.new.example. 300 IN A 192.0.2.7"
)

// TestRFC6672_S3_1_CNAMESynthesis: a DNAME comes with the CNAME it implies for
// the name asked, with the DNAME's TTL. DNSieve adds it when the upstream did
// not, and does not repeat it when it did.
func TestRFC6672_S3_1_CNAMESynthesis(t *testing.T) {
	t.Parallel()
	for name, sent := range map[string][]string{
		"upstream without CNAME": {dname, dnameHost},
		"upstream with CNAME":    {dname, dnameCNAME, dnameHost},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, _ := startProxy(t, answers(sent...), nil)
			for range 2 {
				m := exchange(t, "udp", addr, makeQuery("www.old.example.", dns.TypeA))
				got := map[string]uint32{}
				for _, rr := range m.Answer {
					got[rr.Header().Name+" "+rr.Data().String()] = rr.Header().TTL
				}
				if len(m.Answer) != 3 || len(got) != 3 {
					t.Fatalf("answer %v, want the DNAME, its CNAME and the address", m.Answer)
				}
				ttl, ok := got["www.old.example. www.new.example."]
				if !ok || ttl != got["old.example. new.example."] {
					t.Errorf("answer %v, want a CNAME to www.new.example. with the DNAME's TTL", m.Answer)
				}
			}
		})
	}
}

// TestRFC6672_S2_3_OwnerIsNotRedirected: the owner of the DNAME itself is not
// redirected.
func TestRFC6672_S2_3_OwnerIsNotRedirected(t *testing.T) {
	t.Parallel()
	addr, _ := startProxy(t, answers(dname), nil)
	wantAnswer(t, exchange(t, "udp", addr, makeQuery("old.example.", dns.TypeDNAME)), dname)
}
