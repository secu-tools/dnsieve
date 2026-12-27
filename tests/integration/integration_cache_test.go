// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build integration

package integration

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// TestIntegration_CacheHit verifies that repeated queries are answered from the
// cache: the upstream is asked once.
func TestIntegration_CacheHit(t *testing.T) {
	up := &mockIntegrationClient{name: "upstream", response: makeIntegrationResp("www.example.com", "192.0.2.1", 300)}
	port, cancel := startMockServer(t, nil, nil, up)
	defer cancel()
	for range 3 {
		resp := queryUDPIntegration(t, port, "www.example.com")
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("rcode=%s answers=%d", dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
	}
	if up.Calls() != 1 {
		t.Errorf("upstream asked %d times, want 1", up.Calls())
	}
}
