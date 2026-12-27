// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
)

// -- RFC 8482: Providing Minimal-Sized Responses to ANY Queries --

// TestRFC8482_S4_ANY: by default an ANY query gets one HINFO record with the
// CPU field "RFC8482" (section 4.2) and is not sent upstream. A responder may
// answer differently per transport (section 4.4).
func TestRFC8482_S4_ANY(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode, network string
		minimal       bool
	}{
		{"minimal", "udp", true},
		{"minimal", "tcp", true},
		{"minimal_udp", "udp", true},
		{"minimal_udp", "tcp", false},
		{"forward", "udp", false},
	} {
		t.Run(tc.mode+" "+tc.network, func(t *testing.T) {
			t.Parallel()
			addr, up := startProxy(t, answers(hostA), func(c *config.Config) { c.QueryHandling.ANYQueries = tc.mode })
			m := exchange(t, tc.network, addr, makeQuery("host.example.", dns.TypeANY))
			if !tc.minimal {
				wantAnswer(t, m, hostA)
				return
			}
			wantCalls(t, up, 0)
			if len(m.Answer) != 1 {
				t.Fatalf("answer %v, want one HINFO", m.Answer)
			}
			if h, ok := m.Answer[0].(*dns.HINFO); !ok || h.Cpu != "RFC8482" || h.Os != "" || h.Hdr.Name != "host.example." {
				t.Errorf("answer %v, want HINFO \"RFC8482\" \"\" at host.example.", m.Answer[0])
			}
		})
	}
}
