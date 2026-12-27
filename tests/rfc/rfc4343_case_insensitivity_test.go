// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 4343: Case Insensitivity --

// TestRFC4343_S3_CaseInsensitivity: names that differ only in ASCII case are
// the same name, so they share one cached answer; each client gets its own
// spelling of the question back (section 4.1).
func TestRFC4343_S3_CaseInsensitivity(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, answers(hostA), nil)
	for _, name := range []string{"host.example.", "HOST.EXAMPLE.", "Host.Example.", "hOsT.eXaMpLe."} {
		m := exchange(t, "udp", addr, makeQuery(name, dns.TypeA))
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Errorf("%s: rcode %s, %d answers", name, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
		if got := m.Question[0].Header().Name; got != name {
			t.Errorf("question %s, want %s", got, name)
		}
	}
	wantCalls(t, up, 1)
}
