// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/stats"
)

func withDDR(c *config.Config) {
	c.DDR.Enabled = true
	c.DDR.Hostname = "dns.example.net"
	c.Downstream.DoT.Enabled = true
	c.Downstream.DoH.Enabled = true
}

func askDDR(t *testing.T, h *Handler) *dns.Msg {
	t.Helper()
	r := h.HandleQuery(context.Background(), makeQuery("_dns.resolver.arpa.", dns.TypeSVCB))
	if r == nil || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("reply %v, want NOERROR", r)
	}
	return r
}

// RFC 9462 section 4: the answer names the configured host and SHOULD carry
// its A and AAAA records in the additional section.
func TestDDR_AdditionalAddresses(t *testing.T) {
	h, up := localTestHandler(t, withDDR)
	for range 2 {
		r := askDDR(t, h)
		if len(r.Answer) != 2 || len(r.Extra) != 2 {
			t.Fatalf("%d answer and %d additional records, want 2 and 2: %v", len(r.Answer), len(r.Extra), r)
		}
		for i, want := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if got := r.Extra[i]; dns.RRToType(got) != want || got.Header().Name != "dns.example.net." {
				t.Errorf("additional record %d is %v, want type %s of dns.example.net.", i, got, dns.TypeToString[want])
			}
		}
		if err := r.Pack(); err != nil {
			t.Fatalf("the reply does not pack: %v", err)
		}
	}
	if n := up.calls.Load(); n != 2 {
		t.Errorf("upstream asked %d times, want once per address type", n)
	}
	rep := stats.NewReporter(h.stats, stats.Sources{}).Build("test")
	if q := rep.Queries; q.ByAnswer.DDR != 2 || q.Total != 2 {
		t.Errorf("counted %d DDR answers of %d queries, want 2 of 2", q.ByAnswer.DDR, q.Total)
	}
}

// The address a blocked name gets is not this server's.
func TestDDR_BlockedNameHasNoAddresses(t *testing.T) {
	h, up := localTestHandler(t, withDDR)
	up.blocked = true
	if r := askDDR(t, h); len(r.Answer) != 2 || len(r.Extra) != 0 {
		t.Errorf("want 2 answers and no additional records, got %v", r)
	}
}

// Failed lookups cost the addresses, not the answer.
func TestDDR_FailedLookupKeepsAnswer(t *testing.T) {
	cfg := config.DefaultConfig()
	withDDR(cfg)
	cfg.UpstreamSettings.TimeoutMS = 50
	h, _ := sharedTestHandler(t, cfg, newGatedClient("silent"))
	if r := askDDR(t, h); len(r.Answer) != 2 || len(r.Extra) != 0 {
		t.Errorf("want 2 answers and no additional records, got %v", r)
	}
}

// Without a host name there is nothing RFC 9462 lets the server advertise:
// the local zone answers NODATA and nothing is looked up.
func TestDDR_NoHostnameIsNODATA(t *testing.T) {
	h, up := localTestHandler(t, func(c *config.Config) {
		withDDR(c)
		c.DDR.Hostname = ""
	})
	if r := askDDR(t, h); len(r.Answer) != 0 || len(r.Ns) != 1 {
		t.Errorf("want NODATA with the zone's SOA, got %v", r)
	}
	if n := up.calls.Load(); n != 0 {
		t.Errorf("upstream asked %d times, want 0", n)
	}
}
