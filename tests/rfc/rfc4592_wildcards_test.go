// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// -- RFC 4592: DNS Wildcards --

// TestRFC4592_S2_1_1_WildcardIsLiteralInQuery: only an authoritative server
// expands wildcards. A query for the name "*.example." is an ordinary lookup,
// and its cached answer is not used for other names.
func TestRFC4592_S2_1_1_WildcardIsLiteralInQuery(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
		if q.Question[0].Header().Name == "*.example." {
			return answers("*.example. 300 IN A 192.0.2.9")(q, network)
		}
		return nxdomain(q, network)
	}, nil)
	wantAnswer(t, exchange(t, "udp", addr, makeQuery("*.example.", dns.TypeA)), "*.example. 300 IN A 192.0.2.9")
	if m := exchange(t, "udp", addr, makeQuery("a.example.", dns.TypeA)); m.Rcode != dns.RcodeNameError {
		t.Errorf("a.example.: rcode %s, want the upstream's NXDOMAIN", dns.RcodeToString[m.Rcode])
	}
	wantCalls(t, up, 2)
}

// TestRFC4592_SynthesizedAnswerKeepsProof: a validating client needs the NSEC
// that proves the name was expanded from a wildcard (RFC 4035 section 5.3.4).
func TestRFC4592_SynthesizedAnswerKeepsProof(t *testing.T) {
	t.Parallel()
	addr, _ := startProxy(t, func(q *dns.Msg, _ string) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		resp.Answer = records("a.example. 300 IN A 192.0.2.9",
			"a.example. 300 IN RRSIG A 13 1 300 20300101000000 20200101000000 12345 example. dGVzdA==")
		resp.Ns = records("*.example. 300 IN NSEC z.example. A RRSIG NSEC",
			"*.example. 300 IN RRSIG NSEC 13 1 300 20300101000000 20200101000000 12345 example. dGVzdA==")
		return resp
	}, nil)
	q := ednsQuery("a.example.", dns.TypeA)
	q.Security = true
	m := exchange(t, "udp", addr, q)
	if len(m.Answer) != 2 || len(m.Ns) != 2 || dns.RRToType(m.Ns[0]) != dns.TypeNSEC {
		t.Errorf("answer %v, authority %v, want the signed answer and its NSEC proof", m.Answer, m.Ns)
	}
}
