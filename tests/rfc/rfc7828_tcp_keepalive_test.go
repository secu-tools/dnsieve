// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
)

// -- RFC 7828: The edns-tcp-keepalive EDNS0 Option --

// TestRFC7828_S3_3_Keepalive: a TCP client that uses EDNS is told the idle
// timeout, in units of 100 ms. The option is never sent over UDP (section
// 3.2.2) or to a client without EDNS.
func TestRFC7828_S3_3_Keepalive(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, answers(hostA), func(c *config.Config) { c.TCPKeepalive.ClientTimeoutSec = 45 })

	m := exchange(t, "tcp", addr, ednsQuery("host.example.", dns.TypeA, &dns.TCPKEEPALIVE{}))
	if o := option[*dns.TCPKEEPALIVE](m); o == nil || o.Timeout != 450 {
		t.Errorf("TCP: keepalive %v, want a timeout of 450", o)
	}
	m = exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA))
	if option[*dns.TCPKEEPALIVE](m) != nil {
		t.Error("UDP: keepalive option in the reply")
	}
	m = exchange(t, "tcp", addr, makeQuery("host.example.", dns.TypeA))
	if m.UDPSize != 0 || len(m.Pseudo) != 0 {
		t.Errorf("TCP without EDNS: options %v, want no OPT", m.Pseudo)
	}
	if q := lastQuery(t, up); q.Network != "udp" || option[*dns.TCPKEEPALIVE](q.Msg) != nil {
		t.Error("the client's keepalive option was sent upstream over UDP")
	}
}
