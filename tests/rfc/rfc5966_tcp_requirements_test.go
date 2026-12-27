// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"net"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/testutil"
)

// -- RFC 5966 / RFC 7766: DNS over TCP Requirements --

// TestRFC7766_S6_2_1_ConnectionReuse: a client may send several queries on one
// TCP connection.
func TestRFC7766_S6_2_1_ConnectionReuse(t *testing.T) {
	t.Parallel()
	addr, _ := startProxy(t, answers(hostA), nil)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for i := range 3 {
		q := makeQuery("host.example.", dns.TypeA)
		m, err := testutil.ExchangeStream(conn, q)
		if err != nil {
			t.Fatalf("query %d on the connection: %v", i+1, err)
		}
		if m.ID != q.ID {
			t.Errorf("query %d: reply ID %d, want %d", i+1, m.ID, q.ID)
		}
		wantAnswer(t, m, hostA)
	}
}

// TestRFC7766_S5_TruncatedUpstreamReply: a truncated UDP reply is not used; the
// upstream is asked again over TCP, and the client gets the whole answer.
func TestRFC7766_S5_TruncatedUpstreamReply(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
		resp := answers(hostA)(q, network)
		if network == "udp" {
			resp.Answer, resp.Truncated = nil, true
		}
		return resp
	}, nil)
	m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA))
	wantAnswer(t, m, hostA)
	if m.Truncated {
		t.Error("TC set on a complete answer")
	}
	qs := up.Queries()
	if len(qs) != 2 || qs[0].Network != "udp" || qs[1].Network != "tcp" {
		t.Errorf("upstream queries %v, want one over UDP, then one over TCP", qs)
	}
}
