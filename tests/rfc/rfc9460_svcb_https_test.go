// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// -- RFC 9460: SVCB and HTTPS Resource Records --

// TestRFC9460_RecordsPassUnchanged: HTTPS and SVCB records keep their priority,
// target and parameters, known or not, and the target's addresses stay in the
// additional section (section 4.1).
func TestRFC9460_RecordsPassUnchanged(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		qtype uint16
		rr    string
	}{
		"HTTPS":       {dns.TypeHTTPS, `host.example. 300 IN HTTPS 1 svc.example. alpn="h2,h3" port="8443" ipv4hint="192.0.2.8" key65280="x"`},
		"HTTPS alias": {dns.TypeHTTPS, "host.example. 300 IN HTTPS 0 svc.example."},
		"SVCB":        {dns.TypeSVCB, `host.example. 300 IN SVCB 2 svc.example. alpn="dot" port="853"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, up := startProxy(t, func(q *dns.Msg, _ string) *dns.Msg {
				resp := dnsmsg.NewReply(q)
				resp.Answer = records(tc.rr)
				resp.Extra = records("svc.example. 300 IN A 192.0.2.8")
				return resp
			}, nil)
			for range 2 {
				m := exchange(t, "udp", addr, ednsQuery("host.example.", tc.qtype))
				wantAnswer(t, m, tc.rr)
				if len(m.Extra) != 1 || m.Extra[0].Header().Name != "svc.example." {
					t.Errorf("additional section %v, want the target's address", m.Extra)
				}
			}
			wantCalls(t, up, 1)
		})
	}
}
