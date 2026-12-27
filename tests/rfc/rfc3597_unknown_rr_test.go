// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 3597: Handling of Unknown DNS RR Types --

// TestRFC3597_S3_Transparency: a record of an unknown type is passed on
// unchanged, from the upstream and from the cache.
func TestRFC3597_S3_Transparency(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, answers(opaque), nil)
	for _, network := range []string{"udp", "tcp"} {
		wantAnswer(t, exchange(t, network, addr, makeQuery("host.example.", 65400)), opaque)
	}
	wantCalls(t, up, 1)
	if got := dns.RRToType(lastQuery(t, up).Msg.Question[0]); got != 65400 {
		t.Errorf("the upstream was asked for type %d, want 65400", got)
	}
}
