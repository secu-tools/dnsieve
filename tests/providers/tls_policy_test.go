// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build providers

package providers

import (
	"context"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/tlspolicy"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

type policyClient interface {
	upstream.Client
	NegotiatedTLS() string
}

func livePolicyClient(t *testing.T, proto, addr, profile string) policyClient {
	t.Helper()
	p, _, err := tlspolicy.Compile(tlspolicy.Settings{Profile: profile})
	if err != nil {
		t.Fatal(err)
	}
	o := upstream.TLSOptions{Policy: p}
	var c policyClient
	if proto == "doh" {
		c, err = upstream.NewDoHClient(addr, o, "auto", upstream.ResolveDisabled, 0, nil)
	} else {
		c, err = upstream.NewDoTClient(addr, o, "ipv4", upstream.ResolveDisabled, 0, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func liveQuery(c policyClient) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := c.Query(ctx, dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA))
	return err
}

// Upstreams that support post-quantum key exchange work under pqc and
// negotiate a hybrid.
func TestProviders_TLSPolicy_PQCWorks(t *testing.T) {
	for _, tc := range []struct{ proto, addr string }{
		{"doh", "https://security.cloudflare-dns.com/dns-query"},
		{"dot", "security.cloudflare-dns.com:853"},
		{"doh", "https://dns.google/dns-query"},
		{"doh", "https://dns.adguard-dns.com/dns-query"},
		{"doh", "https://dns.quad9.net/dns-query"},
		{"dot", "dns.quad9.net:853"},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			c := livePolicyClient(t, tc.proto, tc.addr, "pqc")
			if err := liveQuery(c); err != nil {
				t.Fatalf("pqc query: %v", err)
			}
			if !strings.Contains(c.NegotiatedTLS(), "MLKEM") {
				t.Errorf("negotiated %q, want a post-quantum hybrid", c.NegotiatedTLS())
			}
		})
	}
}
