// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// txtResp answers query with one TXT record of n octets of text, split into
// strings of at most 255 octets.
func txtResp(query *dns.Msg, n int) *dns.Msg {
	var parts []string
	for n > 0 {
		k := min(n, 255)
		parts = append(parts, strings.Repeat("x", k))
		n -= k
	}
	resp := dnsmsg.NewReply(query)
	resp.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.Header{Name: query.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
		TXT: rdata.TXT{Txt: parts},
	}}
	return resp
}

// TestServePlain_UDPLimitIsExact: a client without EDNS gets a UDP reply of
// up to 512 octets in full, and TC=1 for anything longer (RFC 1035 s4.2.1,
// RFC 6891 s7). The limit is on the DNS message itself: the 2-octet length
// the DNS library keeps in front of it in memory is not sent on UDP and must
// not count.
func TestServePlain_UDPLimitIsExact(t *testing.T) {
	sizeOf := func(n int, udp bool) (*dns.Msg, int) {
		t.Helper()
		q := makeQuery("txt.example.com", dns.TypeTXT)
		handler := newTestHandler(t, []*dns.Msg{txtResp(q, n)})
		port := downstreamFreePort(t)
		startPlainListenerOnPort(t, handler, port)
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		var resp *dns.Msg
		if udp {
			resp = sendUDPDNSQuery(t, addr, makeQuery("txt.example.com", dns.TypeTXT))
		} else {
			resp = sendTCPDNSQuery(t, addr, makeQuery("txt.example.com", dns.TypeTXT))
		}
		return resp, len(dnsmsg.Wire(resp))
	}

	// Measure the reply over TCP, which never truncates, to find the TXT
	// length that makes it exactly 512 octets. With two strings, each more
	// octet of text is one more octet of reply.
	const base = 300
	_, baseSize := sizeOf(base, false)
	exact := base + 512 - baseSize
	if exact <= 255 || exact > 510 {
		t.Fatalf("calibration out of range: %d octets of text for 512", exact)
	}
	if _, got := sizeOf(exact, false); got != 512 {
		t.Fatalf("calibrated reply is %d octets, want 512", got)
	}

	resp, got := sizeOf(exact, true)
	if resp.Truncated || len(resp.Answer) != 1 || got != 512 {
		t.Errorf("512-octet reply over UDP: TC=%v, %d answers, %d octets; want it whole", resp.Truncated, len(resp.Answer), got)
	}
	resp, _ = sizeOf(exact+1, true)
	if !resp.Truncated || len(resp.Answer) != 0 {
		t.Errorf("513-octet reply over UDP: TC=%v, %d answers; want TC=1 and no answer", resp.Truncated, len(resp.Answer))
	}
}
