// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// -- RFC 9715: IP Fragmentation Avoidance in DNS over UDP --

const maxPayload = 1232

// TestRFC9715_S3_PayloadSize: DNSieve offers 1232 octets to clients and
// upstreams, and sends no larger UDP reply even to a client that offers more;
// TCP has the whole answer.
func TestRFC9715_S3_PayloadSize(t *testing.T) {
	t.Parallel()
	set := manyA(120) // about 2000 octets
	addr, up := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
		resp := answers(set...)(q, network)
		if network == "udp" {
			resp.Answer, resp.Truncated = nil, true
		}
		return resp
	}, nil)
	q := ednsQuery("host.example.", dns.TypeA)
	q.UDPSize = 4096
	m := exchange(t, "udp", addr, q)
	if size := len(dnsmsg.Wire(m)); !m.Truncated || size > maxPayload {
		t.Errorf("tc=%v, %d octets, want TC and at most %d", m.Truncated, size, maxPayload)
	}
	if m.UDPSize != maxPayload {
		t.Errorf("payload size offered to the client: %d, want %d", m.UDPSize, maxPayload)
	}
	if got := up.Queries()[0].Msg.UDPSize; got != maxPayload {
		t.Errorf("payload size offered to the upstream: %d, want %d", got, maxPayload)
	}
	wantAnswer(t, exchange(t, "tcp", addr, ednsQuery("host.example.", dns.TypeA)), set...)
}
