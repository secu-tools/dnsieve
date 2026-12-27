// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 6891: EDNS0 --

// TestRFC6891_S6_1_1_OPTOnlyWhenAsked: a reply has an OPT record if and only if
// the query had one (sections 6.1.1 and 7), whatever the upstream sent.
func TestRFC6891_S6_1_1_OPTOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	addr, _ := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
		resp := answers(hostA)(q, network)
		resp.UDPSize = 4096
		return resp
	}, nil)
	for range 2 {
		m := exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA))
		if m.UDPSize != maxPayload || m.Version != 0 {
			t.Errorf("with EDNS: payload size %d, version %d, want an OPT with %d and 0", m.UDPSize, m.Version, maxPayload)
		}
		if m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA)); m.UDPSize != 0 || len(m.Pseudo) != 0 {
			t.Errorf("without EDNS: payload size %d, options %v, want no OPT", m.UDPSize, m.Pseudo)
		}
	}
}

// TestRFC6891_S6_1_3_BadVersion: a version above 0 gets BADVERS, without an
// upstream query.
func TestRFC6891_S6_1_3_BadVersion(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, answers(hostA), nil)
	q := ednsQuery("host.example.", dns.TypeA)
	q.Version = 1
	if m := exchange(t, "udp", addr, q); m.Rcode != dns.RcodeBadVers || m.Version != 0 {
		t.Errorf("rcode %s, version %d, want BADVERS and 0", dns.RcodeToString[m.Rcode], m.Version)
	}
	wantCalls(t, up, 0)
}

// TestRFC6891_S6_2_3_SmallPayloadSize: a payload size below 512 is treated as
// 512.
func TestRFC6891_S6_2_3_SmallPayloadSize(t *testing.T) {
	t.Parallel()
	set := manyA(20) // more than 100 octets, less than 512
	addr, _ := startProxy(t, answers(set...), nil)
	q := ednsQuery("host.example.", dns.TypeA)
	q.UDPSize = 100
	m := exchange(t, "udp", addr, q)
	if m.Truncated {
		t.Error("truncated below 512 octets")
	}
	wantAnswer(t, m, set...)
}
