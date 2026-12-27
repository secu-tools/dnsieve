// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build providers

package providers

import (
	"context"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestProviders_EncryptedTransports: the DoH and DoT clients work with the
// default TLS profile and certificate checks, also for several queries in a
// row.
func TestProviders_EncryptedTransports(t *testing.T) {
	for _, tc := range []struct{ proto, addr string }{
		{"dot", "1.1.1.1:853"},
		{"dot", "family.cloudflare-dns.com:853"},
		{"dot", "9.9.9.9:853"},
		{"dot", "94.140.14.14:853"},
		{"doh", "https://cloudflare-dns.com/dns-query"},
		{"doh", "https://family.cloudflare-dns.com/dns-query"},
		{"doh", "https://dns.quad9.net/dns-query"},
		{"doh", "https://dns.adguard-dns.com/dns-query"},
	} {
		t.Run(tc.proto+" "+tc.addr, func(t *testing.T) {
			c := livePolicyClient(t, tc.proto, tc.addr, "modern")
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX} {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				resp, err := c.Query(ctx, dnsutil.SetQuestion(new(dns.Msg), "example.com.", qtype))
				cancel()
				if err != nil {
					t.Fatalf("%s: %v", dns.TypeToString[qtype], err)
				}
				if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) == 0 {
					t.Errorf("%s: rcode %s with %d answers", dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode], len(resp.Answer))
				}
			}
		})
	}
}
