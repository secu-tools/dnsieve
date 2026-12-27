// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 1034 + RFC 2181 foundational behavior --

// TestRFC1034_S3_6_2_CNAMEChain: an alias is answered with the CNAME and the
// records of its target, in that order; a CNAME query gets the CNAME alone.
func TestRFC1034_S3_6_2_CNAMEChain(t *testing.T) {
	t.Parallel()
	const alias = "www.example. 300 IN CNAME host.example."
	addr, _ := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
		if dns.RRToType(q.Question[0]) == dns.TypeCNAME {
			return answers(alias)(q, network)
		}
		return answers(alias, hostA)(q, network)
	}, nil)
	// The second round comes from the cache.
	for range 2 {
		wantAnswer(t, exchange(t, "udp", addr, makeQuery("www.example.", dns.TypeA)), alias, hostA)
		wantAnswer(t, exchange(t, "udp", addr, makeQuery("www.example.", dns.TypeCNAME)), alias)
	}
}

// TestRFC2181_S5_RRSetIsWhole: the records of an RRset are sent together and
// with one TTL (sections 5.1 and 5.2), from the upstream and from the cache.
func TestRFC2181_S5_RRSetIsWhole(t *testing.T) {
	t.Parallel()
	set := []string{hostA, "host.example. 300 IN A 192.0.2.2", "host.example. 300 IN A 192.0.2.3"}
	addr, up := startProxy(t, answers(set...), nil)
	for range 2 {
		m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA))
		wantAnswer(t, m, set...)
		for _, rr := range m.Answer {
			if rr.Header().TTL != m.Answer[0].Header().TTL {
				t.Errorf("TTLs differ within the RRset: %v", m.Answer)
			}
		}
	}
	wantCalls(t, up, 1)
}
