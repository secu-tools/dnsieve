// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// -- RFC 7830 / RFC 8467: EDNS(0) Padding --

// TestRFC7830_S4_ReplyPadding: a reply is padded, to a multiple of 468 octets
// (RFC 8467 section 4.1), if and only if the query had the option and came over
// an encrypted transport (RFC 7830 sections 4 and 6).
func TestRFC7830_S4_ReplyPadding(t *testing.T) {
	t.Parallel()
	addr, dot, _ := startDoTProxy(t, answers(hostA), nil)
	padded := func() *dns.Msg { return ednsQuery("host.example.", dns.TypeA, &dns.PADDING{}) }

	m := dot(padded())
	if o := option[*dns.PADDING](m); o == nil || strings.Trim(o.Padding, "0") != "" {
		t.Errorf("DoT: padding %v, want zeros", o)
	}
	if size := len(dnsmsg.Wire(m)); size%468 != 0 {
		t.Errorf("DoT: %d octets, want a multiple of 468", size)
	}
	if option[*dns.PADDING](dot(ednsQuery("host.example.", dns.TypeA))) != nil {
		t.Error("DoT: padding for a client that did not send the option")
	}
	for _, network := range []string{"udp", "tcp"} {
		if option[*dns.PADDING](exchange(t, network, addr, padded())) != nil {
			t.Errorf("%s: padding over an unencrypted transport", network)
		}
	}
}

// TestRFC8467_S4_1_QueryPadding: queries to an encrypted upstream are padded to
// a multiple of 128 octets; those to a plain one are not padded.
func TestRFC8467_S4_1_QueryPadding(t *testing.T) {
	t.Parallel()
	addr, up := startProxyDoTUpstream(t, answers(hostA), nil)
	wantAnswer(t, exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA)), hostA)
	if q := lastQuery(t, up); q.Network != "dot" || option[*dns.PADDING](q.Msg) == nil || q.Size%128 != 0 {
		t.Errorf("%s query of %d octets, options %v, want padding to a multiple of 128", q.Network, q.Size, q.Msg.Pseudo)
	}

	addr, up = startProxy(t, answers(hostA), func(c *config.Config) { c.Privacy.Padding.UpstreamPadding = true })
	exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA, &dns.PADDING{}))
	if option[*dns.PADDING](lastQuery(t, up).Msg) != nil {
		t.Error("padding sent to a plain upstream")
	}
}
