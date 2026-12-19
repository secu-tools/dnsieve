// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package speed

import (
	"testing"

	"github.com/secu-tools/dnsieve/internal/config"
)

// The speed test covers every server of every upstream, in order, each with
// its upstream's block_signals.
func TestEndpoints_EveryServer(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Upstream = []config.UpstreamServer{
		{Address: "9.9.9.9:53", Protocol: "udp"},
		{Name: "P", BlockSignals: []string{"nxdomain"}, Servers: []config.UpstreamEndpoint{
			{Address: "https://p.example/dns-query", Protocol: "doh"},
			{Address: "p.example:853", Protocol: "dot"},
		}},
	}
	got := endpoints(cfg)
	want := []string{"9.9.9.9:53", "https://p.example/dns-query", "p.example:853"}
	if len(got) != len(want) {
		t.Fatalf("%d endpoints", len(got))
	}
	for i, w := range want {
		if got[i].Address != w {
			t.Errorf("endpoint %d = %s, want %s", i, got[i].Address, w)
		}
	}
	if len(got[2].BlockSignals) != 1 || got[2].BlockSignals[0] != "nxdomain" {
		t.Errorf("server carries the upstream's signals: %v", got[2].BlockSignals)
	}
}
