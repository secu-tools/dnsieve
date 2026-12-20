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

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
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
	ups := r.Stats()
	var s []stats.ServerInfo
	for i, u := range ups {
		if len(u.Servers) != 1 || u.Servers[0].UpstreamIndex != i || u.Lookups != 1 || u.Queries != 1 || u.Strategy != "" {
			t.Fatalf("upstream %d: %+v, want 1 lookup, 1 query and no strategy", i, u)
		}
		s = append(s, u.Servers[0])
	}
	if ups[0].Answered != 1 || ups[1].ServFail != 1 || ups[2].Errors != 1 || ups[3].Timeouts != 1 {
		t.Errorf("upstream results: %+v", ups)
	}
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

// An upstream counts each lookup once, by the answer it used, whatever its
// servers were asked and answered.
func TestUpstreamStats_CountsLookupsOnce(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name     string
		strategy string
		a, b     *fakeServer
		queries  uint64
		want     stats.UpstreamInfo
	}{
		{"both servers block", config.StrategyFastest, newFake("a", answerBlock, 0), newFake("b", answerBlock, 0), 2, stats.UpstreamInfo{Blocked: 1}},
		{"handed over after an error", config.StrategyFailover, newFake("a", failError, 0), newFake("b", answerOK, 0), 2, stats.UpstreamInfo{Answered: 1}},
		{"one query", config.StrategyFailover, newFake("a", answerOK, 0), newFake("b", answerOK, 0), 1, stats.UpstreamInfo{Answered: 1}},
		{"no usable answer", config.StrategyFastest, newFake("a", answerFail, 0), newFake("b", failError, 0), 2, stats.UpstreamInfo{ServFail: 1}},
		{"every server fails", config.StrategyFastest, newFake("a", failError, 0), newFake("b", failError, 0), 2, stats.UpstreamInfo{Errors: 1}},
		{"every server silent", config.StrategyFastest, newFake("a", failSilent, 0), newFake("b", failSilent, 0), 2, stats.UpstreamInfo{Timeouts: 1}},
	} {
		r := multiResolver(300*ms, []string{tc.strategy}, []*fakeServer{tc.a, tc.b})
		timed(r, "example.com.")
		// The query of the server that lost may still be finishing.
		deadline := time.Now().Add(2 * time.Second)
		for r.Stats()[0].Queries < tc.queries && time.Now().Before(deadline) {
			time.Sleep(ms)
		}
		got := r.Stats()[0]
		if got.Lookups != 1 || got.Queries != tc.queries || got.Strategy != tc.strategy {
			t.Errorf("%s: %d lookups, %d queries, strategy %q; want 1, %d, %q", tc.name, got.Lookups, got.Queries, got.Strategy, tc.queries, tc.strategy)
		}
		if got.Answered != tc.want.Answered || got.Blocked != tc.want.Blocked || got.ServFail != tc.want.ServFail ||
			got.Errors != tc.want.Errors || got.Timeouts != tc.want.Timeouts {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// An upstream's response time is that of the answer it used, not of its
// slower servers.
func TestUpstreamStats_TimeIsTheAnswers(t *testing.T) {
	r := multiResolver(3*time.Second, []string{config.StrategyFastest}, []*fakeServer{newFake("slow", answerOK, time.Second), newFake("fast", answerOK, 0)})
	timed(r, "example.com.")
	if got := r.Stats()[0]; got.AvgMS >= 900 || got.MaxMS >= 900 {
		t.Errorf("avg %v ms, max %v ms; the answer came from the fast server", got.AvgMS, got.MaxMS)
	}
}
