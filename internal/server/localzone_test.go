// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/stats"
)

// localTestHandler builds a handler in front of one upstream that answers
// at once and counts its queries.
func localTestHandler(t *testing.T, edit func(*config.Config)) (*Handler, *gatedClient) {
	t.Helper()
	cfg := config.DefaultConfig()
	if edit != nil {
		edit(cfg)
	}
	up := newGatedClient("up")
	close(up.release)
	h, _ := sharedTestHandler(t, cfg, up)
	return h, up
}

// Locally served names are answered without any upstream query, whatever
// the whitelist, blacklist or cache would say, and counted as local.
func TestLocalZones_NoUpstreamQuery(t *testing.T) {
	h, up := localTestHandler(t, nil)
	cases := []struct {
		name  string
		qtype uint16
		rcode int
	}{
		{"localhost.", dns.TypeA, dns.RcodeSuccess},
		{"1.1.168.192.in-addr.arpa.", dns.TypePTR, dns.RcodeNameError},
		{"printer.local.", dns.TypeA, dns.RcodeNameError},
		{"router.home.arpa.", dns.TypeAAAA, dns.RcodeNameError},
		{"x.test.", dns.TypeA, dns.RcodeNameError},
		{"foo.resolver.arpa.", dns.TypeA, dns.RcodeSuccess},
	}
	for _, c := range cases {
		q := makeQuery(c.name, c.qtype)
		r := h.HandleQuery(context.Background(), q)
		if r == nil || int(r.Rcode) != c.rcode || r.ID != q.ID || !r.Authoritative {
			t.Errorf("%s: reply %v", c.name, r)
		}
	}
	if n := up.calls.Load(); n != 0 {
		t.Errorf("upstream asked %d times, want 0", n)
	}
	rep := stats.NewReporter(h.stats, stats.Sources{}).Build("test")
	if got := rep.Queries.ByAnswer.Local; got != uint64(len(cases)) {
		t.Errorf("local answers counted = %d, want %d", got, len(cases))
	}
	if rep.Cache.Misses != 0 {
		t.Errorf("a local answer is neither a cache hit nor a miss, got %d misses", rep.Cache.Misses)
	}
}

// Ordinary names still go upstream.
func TestLocalZones_OtherNamesGoUpstream(t *testing.T) {
	h, up := localTestHandler(t, nil)
	h.HandleQuery(context.Background(), makeQuery("www.example.com.", dns.TypeA))
	h.HandleQuery(context.Background(), makeQuery("8.8.8.8.in-addr.arpa.", dns.TypePTR))
	if n := up.calls.Load(); n != 2 {
		t.Errorf("upstream asked %d times, want 2", n)
	}
}

// RFC 6303 section 3: the behaviour can be disabled entirely, or per zone.
func TestLocalZones_DisabledAndExcluded(t *testing.T) {
	h, up := localTestHandler(t, func(c *config.Config) { c.LocalZones.Enabled = false })
	h.HandleQuery(context.Background(), makeQuery("router.home.arpa.", dns.TypeA))
	if up.calls.Load() != 1 {
		t.Error("with local_zones disabled the query must go upstream")
	}

	h, up = localTestHandler(t, func(c *config.Config) { c.LocalZones.Exclude = []string{"home.arpa"} })
	h.HandleQuery(context.Background(), makeQuery("router.home.arpa.", dns.TypeA))
	if up.calls.Load() != 1 {
		t.Error("an excluded zone must go upstream")
	}
	if r := h.HandleQuery(context.Background(), makeQuery("printer.local.", dns.TypeA)); r.Rcode != dns.RcodeNameError || up.calls.Load() != 1 {
		t.Error("zones not excluded must still be answered locally")
	}
}

// DDR answers _dns.resolver.arpa SVCB before the local zone does, so
// enabling local zones does not change it.
func TestLocalZones_DDRFirst(t *testing.T) {
	h, _ := localTestHandler(t, func(c *config.Config) {
		c.DDR.Enabled = true
		c.DDR.Hostname = "dns.example.net"
		c.Downstream.DoT.Enabled = true
	})
	r := h.HandleQuery(context.Background(), makeQuery("_dns.resolver.arpa.", dns.TypeSVCB))
	if len(r.Answer) == 0 {
		t.Fatalf("DDR should answer SVCB, got %v", r)
	}
	if _, ok := r.Answer[0].(*dns.SVCB); !ok {
		t.Errorf("want SVCB, got %T", r.Answer[0])
	}
}

// RFC 5001: NSID substitute mode applies to local answers too.
func TestLocalZones_NSIDSubstitute(t *testing.T) {
	h, _ := localTestHandler(t, func(c *config.Config) {
		c.Privacy.NSID.Mode = "substitute"
		c.Privacy.NSID.Value = "dnsieve-test"
	})
	q := makeQuery("localhost.", dns.TypeA)
	q.UDPSize = 1232
	q.Pseudo = append(q.Pseudo, &dns.NSID{})
	r := h.HandleQuery(context.Background(), q)
	found := false
	for _, rr := range r.Pseudo {
		if _, ok := rr.(*dns.NSID); ok {
			found = true
		}
	}
	if !found {
		t.Error("local answer is missing the substituted NSID")
	}
}

// A config that excludes a name DNSieve does not serve gets a warning.
func TestLocalZones_UnknownExcludeWarns(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.LocalZones.Exclude = []string{"home.arpa", "lan"}
	warns, _ := cfg.Validate()
	n := 0
	for _, w := range warns {
		if strings.Contains(w, "local_zones.exclude") {
			n++
			if !strings.Contains(w, `"lan"`) {
				t.Errorf("warning names the wrong zone: %s", w)
			}
		}
	}
	if n != 1 {
		t.Errorf("want one local_zones warning (for lan), got %d: %v", n, warns)
	}
}
