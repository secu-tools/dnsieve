// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"fmt"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// -- RFC 1035: Standard DNS --

// TestRFC1035_S4_1_1_Header: the reply repeats the query's ID, question and RD
// bit, and has QR and RA set, over UDP and TCP.
func TestRFC1035_S4_1_1_Header(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, answers(hostA), nil)
	for _, network := range []string{"udp", "tcp"} {
		for _, rd := range []bool{true, false} {
			q := makeQuery("host.example.", dns.TypeA)
			q.RecursionDesired = rd
			m := exchange(t, network, addr, q)
			wantAnswer(t, m, hostA)
			if m.ID != q.ID || !m.Response || !m.RecursionAvailable || m.RecursionDesired != rd {
				t.Errorf("%s rd=%v: id=%d (sent %d) qr=%v ra=%v rd=%v", network, rd, m.ID, q.ID, m.Response, m.RecursionAvailable, m.RecursionDesired)
			}
			if len(m.Question) != 1 || m.Question[0].Header().Name != "host.example." || dns.RRToType(m.Question[0]) != dns.TypeA {
				t.Errorf("%s: question %v, want the one sent", network, m.Question)
			}
		}
	}
	wantCalls(t, up, 1)
}

// TestRFC1035_S4_1_1_NameError: NXDOMAIN reaches the client with its SOA.
func TestRFC1035_S4_1_1_NameError(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, nxdomain, nil)
	for range 2 {
		m := exchange(t, "udp", addr, makeQuery("missing.example.", dns.TypeA))
		if m.Rcode != dns.RcodeNameError || len(m.Answer) != 0 {
			t.Errorf("rcode %s with %d answers, want NXDOMAIN and none", dns.RcodeToString[m.Rcode], len(m.Answer))
		}
		if len(m.Ns) != 1 || dns.RRToType(m.Ns[0]) != dns.TypeSOA {
			t.Errorf("authority %v, want the SOA", m.Ns)
		}
	}
	wantCalls(t, up, 1)
}

// TestRFC1035_S4_2_1_UDPLimit: a UDP reply to a query without EDNS is at most
// 512 octets, with TC set when it was cut; TCP has the whole answer.
func TestRFC1035_S4_2_1_UDPLimit(t *testing.T) {
	t.Parallel()
	set := manyA(60)
	addr, _ := startProxy(t, answers(set...), nil)
	m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA))
	if size := len(dnsmsg.Wire(m)); !m.Truncated || size > 512 {
		t.Errorf("UDP: tc=%v, %d octets, want TC and at most 512", m.Truncated, size)
	}
	m = exchange(t, "tcp", addr, makeQuery("host.example.", dns.TypeA))
	if m.Truncated {
		t.Error("TCP: TC set")
	}
	wantAnswer(t, m, set...)
}

// manyA is an RRset of n A records at host.example.
func manyA(n int) []string {
	set := make([]string, n)
	for i := range set {
		set[i] = fmt.Sprintf("host.example. 300 IN A 192.0.2.%d", i+1)
	}
	return set
}
