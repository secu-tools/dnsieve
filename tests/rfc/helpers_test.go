// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

// Package rfc contains DNSieve RFC compliance tests.
//
// DNSieve runs in-process, started as the real binary is, in front of local
// upstreams the tests script. Every query goes over the wire, and nothing
// leaves the machine: no internet access is needed.
//
// Run with: go test -tags rfc ./tests/rfc/ -v
package rfc

import (
	"context"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/testutil/testproxy"
)

// Shared test helpers; see internal/testutil.
var (
	makeQuery = testutil.Query
)

// answerFunc answers an upstream query that arrived over network.
type answerFunc = func(q *dns.Msg, network string) *dns.Msg

// startProxy starts DNSieve in front of a fresh upstream that replies with
// what answer returns; edit, when set, adjusts the config. It returns
// DNSieve's plain DNS address and the upstream.
func startProxy(t *testing.T, answer answerFunc, edit func(*config.Config)) (string, *testutil.Upstream) {
	t.Helper()
	up := testutil.StartUpstream(t, answer)
	cfg := testproxy.Config(t, up.Addr)
	if edit != nil {
		edit(cfg)
	}
	return testproxy.Start(t, cfg), up
}

// records parses records in zone file form.
func records(lines ...string) []dns.RR {
	out := make([]dns.RR, 0, len(lines))
	for _, line := range lines {
		rr, err := dns.New(line)
		if err != nil {
			panic("record " + line + ": " + err.Error())
		}
		out = append(out, rr)
	}
	return out
}

// answers replies NOERROR with the given answer records, whatever the question.
func answers(lines ...string) answerFunc {
	return func(q *dns.Msg, _ string) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		resp.RecursionAvailable = true
		resp.Answer = records(lines...)
		return resp
	}
}

// nxdomain replies NXDOMAIN with the SOA of zone example.
func nxdomain(q *dns.Msg, _ string) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	resp.RecursionAvailable = true
	resp.Rcode = dns.RcodeNameError
	resp.Ns = records("example. 300 IN SOA ns.example. h.example. 1 7200 900 1209600 60")
	return resp
}

// exchange sends q to addr over network ("udp" or "tcp") and returns the reply.
func exchange(t *testing.T, network, addr string, q *dns.Msg) *dns.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, _, err := new(dns.Client).Exchange(ctx, q, network, addr)
	if err != nil {
		t.Fatalf("%s over %s: %v", q.Question[0].Header().Name, network, err)
	}
	return resp
}

// ednsQuery is a query with an OPT record that carries options.
func ednsQuery(name string, qtype uint16, options ...dns.EDNS0) *dns.Msg {
	q := makeQuery(name, qtype)
	q.UDPSize = 1232
	for _, o := range options {
		q.Pseudo = append(q.Pseudo, o)
	}
	return q
}

// option returns the first EDNS option of type T in m, or nil.
func option[T dns.RR](m *dns.Msg) (o T) {
	for _, rr := range m.Pseudo {
		if v, ok := rr.(T); ok {
			return v
		}
	}
	return o
}

// lastQuery returns the query up received last.
func lastQuery(t *testing.T, up *testutil.Upstream) testutil.UpstreamQuery {
	t.Helper()
	qs := up.Queries()
	if len(qs) == 0 {
		t.Fatal("the upstream received no query")
	}
	return qs[len(qs)-1]
}

// wantCalls fails unless up received n queries.
func wantCalls(t *testing.T, up *testutil.Upstream, n int) {
	t.Helper()
	if got := up.Calls(); got != n {
		t.Errorf("the upstream received %d queries, want %d", got, n)
	}
}

// wantAnswer fails unless m is NOERROR with exactly these answer records,
// compared without their TTLs.
func wantAnswer(t *testing.T, m *dns.Msg, lines ...string) {
	t.Helper()
	want := records(lines...)
	ok := m.Rcode == dns.RcodeSuccess && len(m.Answer) == len(want)
	for i := 0; ok && i < len(want); i++ {
		got := m.Answer[i]
		ok = got.Header().Name == want[i].Header().Name &&
			dns.RRToType(got) == dns.RRToType(want[i]) && got.Data().String() == want[i].Data().String()
	}
	if !ok {
		t.Errorf("rcode %s, answer %v, want NOERROR and %v", dns.RcodeToString[m.Rcode], m.Answer, want)
	}
}

const (
	hostA  = "host.example. 300 IN A 192.0.2.1"
	opaque = `host.example. 300 IN TYPE65400 \# 5 0001020304`
)
