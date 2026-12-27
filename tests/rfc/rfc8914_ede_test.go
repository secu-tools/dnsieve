// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// -- RFC 8914: Extended DNS Errors --

// withEDE adds an Extended DNS Error to the answer of host.example.
func withEDE(code uint16) answerFunc {
	return func(q *dns.Msg, network string) *dns.Msg {
		resp := answers(hostA)(q, network)
		resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: code, ExtraText: "from upstream"})
		return resp
	}
}

// TestRFC8914_S3_Forwarded: an error the upstream reports reaches a client that
// uses EDNS; a client without EDNS gets no OPT record to carry it.
func TestRFC8914_S3_Forwarded(t *testing.T) {
	t.Parallel()
	const code = 9 // DNSKEY Missing
	addr, _ := startProxy(t, withEDE(code), nil)
	m := exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA))
	if o := option[*dns.EDE](m); o == nil || o.InfoCode != code || o.ExtraText != "from upstream" {
		t.Errorf("EDE %v, want the upstream's", o)
	}
	if m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA)); len(m.Pseudo) != 0 {
		t.Errorf("options %v for a client without EDNS", m.Pseudo)
	}
}

// TestRFC8914_S4_BlockedCodes: an upstream's Blocked, Censored or Filtered
// error is a block; the reply carries the code set for blocked replies.
func TestRFC8914_S4_BlockedCodes(t *testing.T) {
	t.Parallel()
	for _, code := range []uint16{15, 16, 17} {
		addr, _ := startProxy(t, withEDE(code), func(c *config.Config) { c.Blocking.EDECode = 15 })
		m := exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA))
		wantAnswer(t, m, "host.example. 300 IN A 0.0.0.0")
		if codes := testutil.EDECodes(m); len(codes) != 1 || codes[0] != 15 {
			t.Errorf("upstream code %d: EDE %v, want 15", code, codes)
		}
	}
}
