// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 3225: DO Bit (DNSSEC OK) --

const hostSig = "host.example. 300 IN RRSIG A 13 2 300 20300101000000 20200101000000 12345 example. dGVzdA=="

// TestRFC3225_S3_DOBit: the reply repeats the client's DO bit, and only a
// client that set it gets the signatures. Whichever client asks first, the
// other is answered for its own bit from the same cached answer.
func TestRFC3225_S3_DOBit(t *testing.T) {
	t.Parallel()
	for name, order := range map[string][]bool{"DO first": {true, false}, "DO last": {false, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, up := startProxy(t, answers(hostA, hostSig), nil)
			for _, do := range order {
				q := ednsQuery("host.example.", dns.TypeA)
				q.Security = do
				m := exchange(t, "udp", addr, q)
				if m.Security != do {
					t.Errorf("DO=%v sent, %v in the reply", do, m.Security)
				}
				if do {
					wantAnswer(t, m, hostA, hostSig)
				} else {
					wantAnswer(t, m, hostA)
				}
			}
			wantCalls(t, up, 1)
			if !lastQuery(t, up).Msg.Security {
				t.Error("the upstream query has no DO bit")
			}
		})
	}
}

// TestRFC3225_S3_RRSIGQuery: a client that asks for a DNSSEC type gets it
// without the DO bit.
func TestRFC3225_S3_RRSIGQuery(t *testing.T) {
	t.Parallel()
	addr, _ := startProxy(t, answers(hostSig), nil)
	wantAnswer(t, exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeRRSIG)), hostSig)
}
