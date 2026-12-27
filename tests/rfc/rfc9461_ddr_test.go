// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"fmt"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// -- RFC 9461/9462: Discovery of Designated Resolvers (DDR) --
//
// The target name and the rest of resolver.arpa: see the RFC 9462 tests in
// rfc6303_6761_local_zones_test.go.

// TestRFC9461_DesignatedResolvers: the DoT and DoH listeners are advertised with
// their alpn and port, and DoH with its path (RFC 9461 sections 4 and 5).
func TestRFC9461_DesignatedResolvers(t *testing.T) {
	t.Parallel()
	cert := testutil.SelfSignedCert(t)
	dotPort, dohPort := testutil.FreePort(t), testutil.FreePort(t)
	addr, _ := startProxy(t, nxdomain, func(c *config.Config) {
		c.DDR = config.DDRConfig{Enabled: true, Hostname: "dns.example.net"}
		c.Downstream.TLS.CertBase64, c.Downstream.TLS.KeyBase64 = cert.CertB64, cert.KeyB64
		c.Downstream.DoT.Enabled, c.Downstream.DoT.Port = true, dotPort
		c.Downstream.DoT.ListenAddresses = []string{"127.0.0.1"}
		c.Downstream.DoH.Enabled, c.Downstream.DoH.Port = true, dohPort
		c.Downstream.DoH.ListenAddresses = []string{"127.0.0.1"}
		c.Downstream.DoH.UsePlaintextHTTP = false
	})
	m := exchange(t, "udp", addr, ednsQuery("_dns.resolver.arpa.", dns.TypeSVCB))
	found := map[string]bool{}
	for _, rr := range m.Answer {
		s, ok := rr.(*dns.SVCB)
		if !ok || s.Priority == 0 || s.Target != "dns.example.net." {
			t.Errorf("record %v, want a service record for dns.example.net.", rr)
			continue
		}
		text := s.String()
		switch {
		case strings.Contains(text, `alpn="dot"`):
			found["dot"] = strings.Contains(text, fmt.Sprintf(`port="%d"`, dotPort))
		case strings.Contains(text, "h2"):
			found["doh"] = strings.Contains(text, fmt.Sprintf(`port="%d"`, dohPort)) && strings.Contains(text, `dohpath="/dns-query{?dns}"`)
		}
	}
	if len(m.Answer) != 2 || !found["dot"] || !found["doh"] {
		t.Errorf("answer %v, want DoT on port %d and DoH on port %d with its path", m.Answer, dotPort, dohPort)
	}
}
