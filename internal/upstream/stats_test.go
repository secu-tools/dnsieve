// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// TestResolverStats checks the per-upstream counters: an answer, a
// SERVFAIL, an error and a timeout each land in their own bucket.
func TestResolverStats(t *testing.T) {
	q := makeQuery("stats.example.com.", dns.TypeA)
	answer := dnsmsg.NewReply(q)
	answer.Answer = append(answer.Answer, &dns.A{
		Hdr: dns.Header{Name: "stats.example.com.", Class: dns.ClassINET, TTL: 60},
		A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.1")},
	})
	servfail := dnsmsg.NewReply(q)
	servfail.Rcode = dns.RcodeServerFailure

	clients := []Client{
		&mockClient{name: "ok", response: answer},
		&mockClient{name: "sf", response: servfail},
		&mockClient{name: "err", err: errors.New("connection refused")},
		&mockClient{name: "slow", response: answer, delay: time.Second},
	}
	cfg := logging.DefaultConfig()
	cfg.StdoutMode = "off"
	r := NewResolverFromClients(clients, 100*time.Millisecond, logging.NewStdoutOnly(cfg, "test"))
	r.Resolve(context.Background(), q)

	if r.Upstreams() != 4 {
		t.Fatalf("Upstreams() = %d", r.Upstreams())
	}
	s := r.Stats()
	check := func(i int, field string, got, want uint64) {
		t.Helper()
		if got != want {
			t.Errorf("server %d (%s) %s = %d, want %d", i, s[i].Address, field, got, want)
		}
	}
	for i := range s {
		check(i, "queries", s[i].Queries, 1)
	}
	check(0, "answered", s[0].Answered, 1)
	check(1, "servfail", s[1].ServFail, 1)
	check(2, "errors", s[2].Errors, 1)
	check(3, "timeouts", s[3].Timeouts, 1)
	if s[2].AvgMS != 0 || s[3].AvgMS != 0 {
		t.Errorf("failed queries counted in the average: %v, %v", s[2].AvgMS, s[3].AvgMS)
	}
	var nilResolver *Resolver
	if nilResolver.Upstreams() != 0 {
		t.Error("nil resolver has upstreams")
	}
}
