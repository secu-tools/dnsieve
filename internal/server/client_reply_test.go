// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Tests for what a client is sent, as opposed to what is cached: DNSSEC
// records only to clients that set DO (RFC 3225), the client's own RD and CD
// bits, and the JSON API ?cd= and ?edns_client_subnet= parameters, which must
// reach the upstream query exactly as the matching wire bits and options do.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	neturl "net/url"
	"strings"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// recordingUpstream records every query it is sent and answers each with
// answer(query).
type recordingUpstream struct {
	mu      sync.Mutex
	queries []*dns.Msg
	answer  func(q *dns.Msg) *dns.Msg
}

func (r *recordingUpstream) Query(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if err := msg.Pack(); err != nil {
		return nil, err
	}
	q := new(dns.Msg)
	q.Data = append([]byte(nil), msg.Data...)
	if err := q.Unpack(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.queries = append(r.queries, q)
	r.mu.Unlock()

	resp := r.answer(q)
	if err := resp.Pack(); err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	out.Data = append([]byte(nil), resp.Data...)
	if err := out.Unpack(); err != nil {
		return nil, err
	}
	out.ID = msg.ID
	return out, nil
}

func (r *recordingUpstream) String() string { return "recording" }

func (r *recordingUpstream) Close() {}

func (r *recordingUpstream) sent() []*dns.Msg {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*dns.Msg(nil), r.queries...)
}

// signedAnswer answers q with an A record and its RRSIG, plus an NSEC and its
// RRSIG in the authority section, as a DNSSEC-signing upstream does for DO=1.
func signedAnswer(q *dns.Msg) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	resp.RecursionAvailable = true
	name := q.Question[0].Header().Name
	resp.Answer = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}},
		&dns.RRSIG{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
			RRSIG: rdata.RRSIG{TypeCovered: dns.TypeA, Algorithm: 8, Labels: 2, OrigTTL: 300, SignerName: name}},
	}
	resp.Ns = []dns.RR{
		&dns.NSEC{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, NSEC: rdata.NSEC{NextDomain: "z." + name}},
		&dns.RRSIG{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
			RRSIG: rdata.RRSIG{TypeCovered: dns.TypeNSEC, Algorithm: 8, Labels: 2, OrigTTL: 300, SignerName: name}},
	}
	return resp
}

func newRecordingHandler(t *testing.T, mutate func(*config.Config), up *recordingUpstream) *Handler {
	t.Helper()
	cfg := config.DefaultConfig()
	if mutate != nil {
		mutate(cfg)
	}
	h, _ := buildTestHandler(cfg, nil, nil, []upstream.Client{up}, nil)
	return h
}

// dohJSON sends a JSON API GET and returns the decoded reply.
func dohJSON(t *testing.T, h *Handler, params string) dnsJSONResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/dns-query?"+params, nil)
	req.Header.Set("Accept", "application/dns-json")
	w := httptest.NewRecorder()
	dohHandler(w, req, h, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	if w.Code != http.StatusOK {
		t.Fatalf("%s: HTTP %d: %s", params, w.Code, w.Body.String())
	}
	var jr dnsJSONResponse
	if err := json.Unmarshal(w.Body.Bytes(), &jr); err != nil {
		t.Fatalf("%s: decode: %v", params, err)
	}
	return jr
}

func rrTypes(rrs []dns.RR) []uint16 {
	out := []uint16{}
	for _, rr := range rrs {
		out = append(out, dns.RRToType(rr))
	}
	return out
}

func jsonTypes(rrs []dnsJSONRR) []uint16 {
	out := []uint16{}
	for _, rr := range rrs {
		out = append(out, rr.Type)
	}
	return out
}

func subnetOf(m *dns.Msg) *dns.SUBNET {
	for _, rr := range m.Pseudo {
		if s, ok := rr.(*dns.SUBNET); ok {
			return s
		}
	}
	return nil
}

// --- #5 DNSSEC records only for DO clients ---

func TestClientReply_StripsDNSSECForNonDOClients(t *testing.T) {
	up := &recordingUpstream{answer: signedAnswer}
	h := newRecordingHandler(t, nil, up)

	_, plain := dohPost(t, h, makeQuery("signed.example.com", dns.TypeA))
	if got := fmt.Sprint(rrTypes(plain.Answer), rrTypes(plain.Ns)); got != "[1] []" {
		t.Errorf("non-DO client got Answer/Authority types %s, want [1] []", got)
	}

	// The same cache entry still holds the signatures for a DO client.
	_, signed := dohPost(t, h, makeQueryDO("signed.example.com", dns.TypeA))
	if got := fmt.Sprint(rrTypes(signed.Answer), rrTypes(signed.Ns)); got != "[1 46] [47 46]" {
		t.Errorf("DO client got %s, want [1 46] [47 46]", got)
	}
	if !signed.Security {
		t.Error("DO client: DO bit not echoed")
	}

	for _, q := range up.sent() {
		if !q.Security {
			t.Error("upstream query without DO=1")
		}
	}
}

func TestClientReply_KeepsExplicitlyQueriedDNSSECType(t *testing.T) {
	// A query for DNSKEY gets its DNSKEY records without DO; their RRSIG is
	// still left out. (A query for type RRSIG itself: see
	// TestClientReply_RRSIGQueryResolved.)
	up := &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		name := q.Question[0].Header().Name
		resp.Answer = []dns.RR{
			&dns.DNSKEY{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
				DNSKEY: rdata.DNSKEY{Flags: 257, Protocol: 3, Algorithm: 8, PublicKey: "AwEAAQ=="}},
			&dns.RRSIG{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
				RRSIG: rdata.RRSIG{TypeCovered: dns.TypeDNSKEY, Algorithm: 8, Labels: 2, OrigTTL: 300, SignerName: name}},
		}
		return resp
	}}
	h := newRecordingHandler(t, nil, up)
	_, resp := dohPost(t, h, makeQuery("signed.example.com", dns.TypeDNSKEY))
	if got := fmt.Sprint(rrTypes(resp.Answer)); got != "[48]" {
		t.Errorf("type=DNSKEY without DO got Answer types %s, want [48]", got)
	}
	_, resp = dohPost(t, h, makeQueryDO("signed.example.com", dns.TypeDNSKEY))
	if got := fmt.Sprint(rrTypes(resp.Answer)); got != "[48 46]" {
		t.Errorf("type=DNSKEY with DO got Answer types %s, want [48 46]", got)
	}
}

// signedReferralAnswer answers with signed records in every section: the
// answer RRset with its RRSIG, NSEC and its RRSIG in Authority, and signed
// glue in Additional. For a query of type RRSIG the answer is RRSIGs.
func signedReferralAnswer(q *dns.Msg) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	resp.RecursionAvailable = true
	name := q.Question[0].Header().Name
	sig := func(owner string, covered uint16) dns.RR {
		return &dns.RRSIG{Hdr: dns.Header{Name: owner, Class: dns.ClassINET, TTL: 300},
			RRSIG: rdata.RRSIG{TypeCovered: covered, Algorithm: 8, Labels: 2, OrigTTL: 300, SignerName: name}}
	}
	if dns.RRToType(q.Question[0]) == dns.TypeRRSIG {
		resp.Answer = []dns.RR{sig(name, dns.TypeA), sig(name, dns.TypeMX)}
	} else {
		resp.Answer = []dns.RR{
			&dns.MX{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, MX: rdata.MX{Preference: 10, Mx: "mail." + name}},
			sig(name, dns.TypeMX),
		}
	}
	resp.Ns = []dns.RR{
		&dns.NSEC{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, NSEC: rdata.NSEC{NextDomain: "z." + name}},
		sig(name, dns.TypeNSEC),
	}
	resp.Extra = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "mail." + name, Class: dns.ClassINET, TTL: 300}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.25")}},
		sig("mail."+name, dns.TypeA),
	}
	return resp
}

func TestClientReply_StripsDNSSECFromAdditional(t *testing.T) {
	// RFC 3225 s3 covers every section: signed glue in Additional is not sent
	// to a client without DO either. A DO client still gets it.
	up := &recordingUpstream{answer: signedReferralAnswer}
	h := newRecordingHandler(t, nil, up)

	_, plain := dohPost(t, h, makeQuery("signed.example.com", dns.TypeMX))
	if got := fmt.Sprint(rrTypes(plain.Answer), rrTypes(plain.Ns), rrTypes(plain.Extra)); got != "[15] [] [1]" {
		t.Errorf("non-DO client got Answer/Authority/Additional types %s, want [15] [] [1]", got)
	}
	_, signed := dohPost(t, h, makeQueryDO("signed.example.com", dns.TypeMX))
	if got := fmt.Sprint(rrTypes(signed.Answer), rrTypes(signed.Ns), rrTypes(signed.Extra)); got != "[15 46] [47 46] [1 46]" {
		t.Errorf("DO client got %s, want [15 46] [47 46] [1 46]", got)
	}
	if !signed.Security {
		t.Error("DO client: DO bit not echoed")
	}
}

func TestClientReply_DOAndNonDOShareOneCacheEntry(t *testing.T) {
	// One cache entry serves both kinds of client. It holds the upstream's
	// signed answer as received (RFC 3225 s3: "cached data MUST NOT be
	// modified"), and each client is cut down only when its reply is written:
	// a DO client still gets every signature from an entry a non-DO client
	// filled, and the other way round.
	for _, doFirst := range []bool{false, true} {
		up := &recordingUpstream{answer: signedReferralAnswer}
		h := newRecordingHandler(t, nil, up)
		plainQ := func() *dns.Msg { return makeQuery("shared.example.com", dns.TypeMX) }
		signedQ := func() *dns.Msg { return makeQueryDO("shared.example.com", dns.TypeMX) }
		order := []func() *dns.Msg{plainQ, signedQ, plainQ, signedQ}
		if doFirst {
			order = []func() *dns.Msg{signedQ, plainQ, signedQ, plainQ}
		}
		for i, mk := range order {
			q := mk()
			wantDO := q.Security
			_, resp := dohPost(t, h, q)
			got := fmt.Sprint(rrTypes(resp.Answer), rrTypes(resp.Ns), rrTypes(resp.Extra))
			want := "[15] [] [1]"
			if wantDO {
				want = "[15 46] [47 46] [1 46]"
			}
			if got != want {
				t.Errorf("doFirst=%v query %d DO=%v: got %s, want %s", doFirst, i, wantDO, got, want)
			}
			if resp.Security != wantDO {
				t.Errorf("doFirst=%v query %d: DO echoed as %v, want %v", doFirst, i, resp.Security, wantDO)
			}
		}
		if n := len(up.sent()); n != 1 {
			t.Errorf("doFirst=%v: upstream asked %d times, want once", doFirst, n)
		}
	}
}

func TestClientReply_BlockedEntrySharedAcrossDO(t *testing.T) {
	// A blocked reply is cached once for DO=0 and DO=1 clients as well. Each
	// still gets its own DO echo, and the EDE 15 (Blocked, RFC 8914) only
	// when its query had an OPT record (RFC 6891 s7), whichever client's
	// query filled the entry.
	refused := func(q *dns.Msg) *dns.Msg {
		r := dnsmsg.NewReply(q)
		r.Rcode = dns.RcodeRefused
		return r
	}
	for _, doFirst := range []bool{false, true} {
		up := &recordingUpstream{answer: refused}
		h := newRecordingHandler(t, func(c *config.Config) { c.Blocking.EDECode = 15 }, up)
		order := []bool{false, true, false}
		if doFirst {
			order = []bool{true, false, true}
		}
		for i, do := range order {
			q := makeQuery("blocked.example.com", dns.TypeA)
			if do {
				q = makeQueryDO("blocked.example.com", dns.TypeA)
			}
			_, resp := dohPost(t, h, q)
			if got := fmt.Sprint(rrTypes(resp.Answer)); got != "[1]" || resp.Answer[0].(*dns.A).A.Addr.String() != "0.0.0.0" {
				t.Fatalf("doFirst=%v query %d DO=%v: answer %v, want the null-mode block 0.0.0.0", doFirst, i, do, resp.Answer)
			}
			if resp.Security != do {
				t.Errorf("doFirst=%v query %d: DO echoed as %v, want %v", doFirst, i, resp.Security, do)
			}
			hasEDE := false
			for _, rr := range resp.Pseudo {
				if ede, ok := rr.(*dns.EDE); ok && ede.InfoCode == dns.ExtendedErrorBlocked {
					hasEDE = true
				}
			}
			if hasEDE != do { // makeQueryDO has an OPT record, makeQuery none
				t.Errorf("doFirst=%v query %d DO=%v: EDE 15 present=%v", doFirst, i, do, hasEDE)
			}
		}
		if n := len(up.sent()); n != 1 {
			t.Errorf("doFirst=%v: upstream asked %d times, want once", doFirst, n)
		}
	}
}

func TestClientReply_ADOnlyWhenQueryHadDOOrAD(t *testing.T) {
	// RFC 6840 s5.8: AD only for a query that set DO or AD. The JSON API
	// reports validation in its AD field whatever ?do= says.
	up := &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg {
		r := dnsmsg.NewReply(q)
		r.AuthenticatedData = true
		name := q.Question[0].Header().Name
		r.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}}}
		return r
	}}
	h := newRecordingHandler(t, nil, up)
	const name = "ad.example.com"
	adQuery := func() *dns.Msg { q := makeQuery(name, dns.TypeA); q.AuthenticatedData = true; return q }
	for _, tc := range []struct {
		label string
		q     func() *dns.Msg
		want  bool
	}{
		{"no EDNS, no AD", func() *dns.Msg { return makeQuery(name, dns.TypeA) }, false},
		{"EDNS without DO", func() *dns.Msg { return makeQueryWithOPT(name, dns.TypeA) }, false},
		{"DO", func() *dns.Msg { return makeQueryDO(name, dns.TypeA) }, true},
		{"AD", adQuery, true},
		{"no EDNS, no AD again", func() *dns.Msg { return makeQuery(name, dns.TypeA) }, false},
	} {
		_, resp := dohPost(t, h, tc.q())
		if resp.AuthenticatedData != tc.want {
			t.Errorf("%s: AD=%v, want %v", tc.label, resp.AuthenticatedData, tc.want)
		}
	}
	if !dohJSON(t, h, "name="+name+"&type=A").AD {
		t.Error("JSON without do: AD field false for a validated answer")
	}
	if n := len(up.sent()); n != 1 {
		t.Errorf("upstream asked %d times, want once (one shared entry)", n)
	}

	// An answer the upstream did not validate never gains AD.
	up2 := &recordingUpstream{answer: signedAnswer}
	h2 := newRecordingHandler(t, nil, up2)
	if _, resp := dohPost(t, h2, makeQueryDO("plain.example.com", dns.TypeA)); resp.AuthenticatedData {
		t.Error("AD set on an answer the upstream did not mark validated")
	}
}

func TestClientReply_RRSIGQueryResolved(t *testing.T) {
	// A query for RRSIG is well-formed, so every listener resolves it. A
	// client without DO gets the RRSIGs it asked for, but no other DNSSEC
	// records in the Authority and Additional sections.
	up := &recordingUpstream{answer: signedReferralAnswer}
	// The answer's glue is for an MX record the RRSIG query does not get,
	// which scrubbing would remove; this test is about DNSSEC stripping.
	h := newRecordingHandler(t, func(c *config.Config) { c.QueryHandling.ScrubResponses = false }, up)

	query := makeQuery("signed.example.com", dns.TypeRRSIG)
	if acceptMsg(query) != dns.MsgAccept {
		t.Fatal("acceptMsg rejects a query for RRSIG")
	}

	resp, _ := h.handle(context.Background(), query)
	h.prepareClientResponse(query, resp, edns.TransportTLS)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %d, want NOERROR", resp.Rcode)
	}
	if got := fmt.Sprint(rrTypes(resp.Answer), rrTypes(resp.Ns), rrTypes(resp.Extra)); got != "[46 46] [] [1]" {
		t.Errorf("non-DO client got Answer/Authority/Additional types %s, want [46 46] [] [1]", got)
	}
	if err := resp.Pack(); err != nil {
		t.Errorf("reply does not pack: %v", err)
	}

	sent := up.sent()
	if len(sent) != 1 {
		t.Fatalf("upstream asked %d times, want once", len(sent))
	}
	if q := sent[0]; dns.RRToType(q.Question[0]) != dns.TypeRRSIG || !q.Security || !q.RecursionDesired {
		t.Errorf("upstream query: type %d DO=%v RD=%v, want RRSIG with DO and RD", dns.RRToType(q.Question[0]), q.Security, q.RecursionDesired)
	}

	doQuery := makeQueryDO("signed.example.com", dns.TypeRRSIG)
	resp, _ = h.handle(context.Background(), doQuery)
	h.prepareClientResponse(doQuery, resp, edns.TransportTLS)
	if got := fmt.Sprint(rrTypes(resp.Answer), rrTypes(resp.Ns), rrTypes(resp.Extra)); got != "[46 46] [47 46] [1 46]" {
		t.Errorf("DO client got %s, want [46 46] [47 46] [1 46]", got)
	}
}

func TestClientReply_JSONStripsDNSSECUnlessDO(t *testing.T) {
	up := &recordingUpstream{answer: signedAnswer}
	h := newRecordingHandler(t, nil, up)

	if got := jsonTypes(dohJSON(t, h, "name=signed.example.com&type=A").Answer); fmt.Sprint(got) != "[1]" {
		t.Errorf("JSON without do: Answer types %v, want [1]", got)
	}
	if got := jsonTypes(dohJSON(t, h, "name=signed.example.com&type=A&do=1").Answer); fmt.Sprint(got) != "[1 46]" {
		t.Errorf("JSON with do=1: Answer types %v, want [1 46]", got)
	}
}

// --- RD and CD echo ---

func TestClientReply_EchoesRDAndAsksUpstreamWithRD(t *testing.T) {
	up := &recordingUpstream{answer: signedAnswer}
	h := newRecordingHandler(t, nil, up)

	q := makeQuery("rd.example.com", dns.TypeA)
	q.RecursionDesired = false
	_, resp := dohPost(t, h, q)
	if resp.RecursionDesired {
		t.Error("RD=0 query answered with RD=1 (RFC 1035 s4.1.1)")
	}
	if sent := up.sent(); len(sent) != 1 || !sent[0].RecursionDesired {
		t.Error("upstream query must carry RD=1")
	}

	// An RD=1 client is answered from the same entry, with RD=1.
	_, resp = dohPost(t, h, makeQuery("rd.example.com", dns.TypeA))
	if !resp.RecursionDesired {
		t.Error("RD=1 query answered with RD=0")
	}
	if n := len(up.sent()); n != 1 {
		t.Errorf("upstream asked %d times, want 1 (RD is not part of the key)", n)
	}
}

// --- #6 JSON ?cd= and ?edns_client_subnet= ---

func TestBuildQueryFromJSONParams_CDFlag(t *testing.T) {
	for _, tc := range []struct {
		param string
		want  bool
	}{
		{"&cd=1", true}, {"&cd=true", true}, {"&cd=TRUE", true}, {"&cd=t", true}, {"&cd=yes", true},
		{"&cd=0", false}, {"&cd=false", false}, {"&cd=", false}, {"", false},
	} {
		wire, status, msg := bare(buildQueryFromJSONParams(httptest.NewRequest("GET", "/dns-query?name=example.com&type=A"+tc.param, nil).URL.Query()))
		if status != http.StatusOK {
			t.Fatalf("%q: status %d (%s)", tc.param, status, msg)
		}
		q := new(dns.Msg)
		dnsmsg.SetWire(q, wire)
		if err := q.Unpack(); err != nil {
			t.Fatalf("%q: unpack: %v", tc.param, err)
		}
		if q.CheckingDisabled != tc.want {
			t.Errorf("%q: CD=%v, want %v", tc.param, q.CheckingDisabled, tc.want)
		}
	}
}

func TestBuildQueryFromJSONParams_DOFlagSpellings(t *testing.T) {
	for _, v := range []string{"t", "yes", "TRUE", " 1 "} {
		wire, _, _ := bare(buildQueryFromJSONParams(httptest.NewRequest("GET", "/dns-query?name=example.com&do="+neturl.QueryEscape(v), nil).URL.Query()))
		q := new(dns.Msg)
		dnsmsg.SetWire(q, wire)
		if err := q.Unpack(); err != nil || !q.Security {
			t.Errorf("do=%q: DO not set (err %v)", v, err)
		}
	}
}

func TestBuildQueryFromJSONParams_ECS(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  string // "" for no ECS option
	}{
		{"203.0.113.77/24", "203.0.113.0/24"},
		{"8.8.5.77/23", "8.8.4.0/23"},
		{"2001:4860:1234:56ff::1/52", "2001:4860:1234:5000::/52"},
		{"198.51.100.7", "198.51.100.7/32"},
		{"2001:db8:1:2::5/48", "2001:db8:1::/48"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"not-a-subnet", ""},
		{"1.2.3.4/33", ""},
		{"fe80::1%eth0", ""},
		{"::ffff:1.2.3.4", ""},
		{"", ""},
	} {
		// Encoded, so "%eth0" and "/" reach the handler as written.
		params := neturl.Values{"name": {"example.com"}, "type": {"A"}, "edns_client_subnet": {tc.value}}
		url := "/dns-query?" + params.Encode()
		wire, status, msg := bare(buildQueryFromJSONParams(httptest.NewRequest("GET", url, nil).URL.Query()))
		if status != http.StatusOK {
			t.Fatalf("%s: status %d (%s)", url, status, msg)
		}
		q := new(dns.Msg)
		dnsmsg.SetWire(q, wire)
		if err := q.Unpack(); err != nil {
			t.Fatalf("%s: unpack: %v", url, err)
		}
		s := subnetOf(q)
		got := ""
		if s != nil {
			got = netip.PrefixFrom(s.Address, int(s.Netmask)).String()
			if wantFamily := map[bool]uint16{true: 1, false: 2}[s.Address.Is4()]; s.Family != wantFamily || s.Scope != 0 {
				t.Errorf("%s: FAMILY %d SCOPE %d, want %d and 0", url, s.Family, s.Scope, wantFamily)
			}
			if q.Security {
				t.Errorf("%s: ECS alone must not set DO", url)
			}
		}
		if got != tc.want {
			t.Errorf("edns_client_subnet=%q: ECS %q, want %q", tc.value, got, tc.want)
		}
	}
}

func TestJSONParams_CDReachesUpstreamAndPartitionsCache(t *testing.T) {
	up := &recordingUpstream{answer: signedAnswer}
	h := newRecordingHandler(t, nil, up)

	if jr := dohJSON(t, h, "name=cd.example.com&type=A&cd=1"); !jr.CD {
		t.Error("JSON reply to cd=1 has CD=false")
	}
	dohJSON(t, h, "name=cd.example.com&type=A")
	dohJSON(t, h, "name=cd.example.com&type=A&cd=true")

	sent := up.sent()
	if len(sent) != 2 {
		t.Fatalf("upstream asked %d times, want 2 (cd=1 and cd=0 are cached apart)", len(sent))
	}
	if !sent[0].CheckingDisabled || sent[1].CheckingDisabled {
		t.Errorf("upstream CD bits = %v, %v; want true, false", sent[0].CheckingDisabled, sent[1].CheckingDisabled)
	}
}

func TestJSONParams_ECSFollowsThePrivacyMode(t *testing.T) {
	for _, tc := range []struct {
		mode, subnet, param string
		want                string
	}{
		{"strip", "", "203.0.113.0/24", ""},
		{"forward", "", "1.2.3.77/24", "1.2.3.0/24"},
		{"forward", "", "192.168.1.0/24", ""}, // not publicly routable: never forwarded
		{"substitute", "8.8.8.0/24", "1.2.3.0/24", "8.8.8.0/24"},
	} {
		up := &recordingUpstream{answer: signedAnswer}
		h := newRecordingHandler(t, func(c *config.Config) {
			c.Privacy.ECS.Mode = tc.mode
			c.Privacy.ECS.Subnet = tc.subnet
		}, up)
		dohJSON(t, h, "name=ecs.example.com&type=A&edns_client_subnet="+neturl.QueryEscape(tc.param))
		sent := up.sent()
		if len(sent) != 1 {
			t.Fatalf("%s: upstream asked %d times", tc.mode, len(sent))
		}
		got := ""
		if s := subnetOf(sent[0]); s != nil {
			got = netip.PrefixFrom(s.Address, int(s.Netmask)).Masked().String()
		}
		if got != tc.want {
			t.Errorf("mode %s, param %s: upstream ECS %q, want %q", tc.mode, tc.param, got, tc.want)
		}
	}
}

func TestJSONParams_ForwardedECSIsCachedPerSubnet(t *testing.T) {
	up := &recordingUpstream{answer: signedAnswer}
	h := newRecordingHandler(t, func(c *config.Config) { c.Privacy.ECS.Mode = "forward" }, up)

	dohJSON(t, h, "name=cdn.example.com&type=A&edns_client_subnet=1.2.3.0/24")
	dohJSON(t, h, "name=cdn.example.com&type=A&edns_client_subnet=1.2.3.99/24") // same /24: hit
	if n := len(up.sent()); n != 1 {
		t.Fatalf("same subnet: upstream asked %d times, want 1", n)
	}
	dohJSON(t, h, "name=cdn.example.com&type=A&edns_client_subnet=5.6.7.0/24")
	dohJSON(t, h, "name=cdn.example.com&type=A")
	if n := len(up.sent()); n != 3 {
		t.Errorf("another subnet and no subnet: upstream asked %d times in all, want 3", n)
	}
}

// --- HTTP caching ---

func TestDoH_VaryAcceptOnEveryReply(t *testing.T) {
	// JSON and wire replies share a URL, so every reply names Accept in Vary
	// (RFC 9110 s12.5.5).
	up := &recordingUpstream{answer: signedAnswer}
	h := newRecordingHandler(t, nil, up)
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")

	q := makeQuery("vary.example.com", dns.TypeA)
	q.ID = 0
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	wirePost := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(append([]byte(nil), dnsmsg.Wire(q)...)))
	wirePost.Header.Set("Content-Type", "application/dns-message")
	jsonGet := httptest.NewRequest(http.MethodGet, "/dns-query?name=vary.example.com&type=A", nil)
	jsonGet.Header.Set("Accept", "application/dns-json")
	badGet := httptest.NewRequest(http.MethodGet, "/dns-query", nil)
	preflight := httptest.NewRequest(http.MethodOptions, "/dns-query", nil)

	for _, tc := range []struct {
		label string
		req   *http.Request
		code  int
	}{
		{"wire POST", wirePost, http.StatusOK},
		{"JSON GET", jsonGet, http.StatusOK},
		{"HTTP 400", badGet, http.StatusBadRequest},
		{"OPTIONS", preflight, http.StatusNoContent},
	} {
		w := httptest.NewRecorder()
		dohHandler(w, tc.req, h, logger)
		if w.Code != tc.code {
			t.Errorf("%s: HTTP %d, want %d", tc.label, w.Code, tc.code)
		}
		if got := w.Result().Header.Get("Vary"); got != "Accept" {
			t.Errorf("%s: Vary=%q, want Accept", tc.label, got)
		}
	}
}

// --- NSID in forward mode ---

// TestNSIDForward_OnlyToClientsThatAsk: an upstream's NSID is cached with the
// answer, and must not reach a client that did not request it (RFC 5001 s2.2).
func TestNSIDForward_OnlyToClientsThatAsk(t *testing.T) {
	up := &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg {
		resp := signedAnswer(q)
		resp.UDPSize = 1232
		resp.Pseudo = append(resp.Pseudo, &dns.NSID{Nsid: "6e31"})
		return resp
	}}
	h := newRecordingHandler(t, func(c *config.Config) { c.Privacy.NSID.Mode = "forward" }, up)

	ask := func(wantsNSID bool) []string {
		t.Helper()
		q := makeQuery("nsid.example.com", dns.TypeA)
		q.UDPSize = 1232
		if wantsNSID {
			q.Pseudo = append(q.Pseudo, &dns.NSID{})
		}
		_, resp := dohPost(t, h, q)
		_, vals := nsidCount(resp)
		return vals
	}

	if vals := ask(true); len(vals) != 1 || vals[0] != "6e31" {
		t.Errorf("client that asked: NSID options = %v, want [6e31]", vals)
	}
	if vals := ask(false); len(vals) != 0 {
		t.Errorf("client that did not ask: NSID options = %v, want none", vals)
	}
	if vals := ask(true); len(vals) != 1 || vals[0] != "6e31" {
		t.Errorf("cache hit for a client that asked: NSID options = %v, want [6e31]", vals)
	}
	if n := len(up.sent()); n != 1 {
		t.Fatalf("upstream asked %d times, want 1 (the others from cache)", n)
	}
}

// --- Internationalized names in the JSON API ---

// TestJSONParams_UnicodeName: an internationalized ?name= is asked in its
// A-label form (RFC 5891 s3.2), and shares the cache entry of that form.
func TestJSONParams_UnicodeName(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"m\u00fcnchen.de", "xn--mnchen-3ya.de."},
		{"M\u00dcNCHEN.DE.", "xn--mnchen-3ya.de."},
		{"mu\u0308nchen.de", "xn--mnchen-3ya.de."},     // u and a combining diaeresis
		{"m\u00fcnchen\u3002de", "xn--mnchen-3ya.de."}, // ideographic full stop
		{"_dmarc.m\u00fcnchen.de", "_dmarc.xn--mnchen-3ya.de."},
		{"fa\u00df.de", "xn--fa-hia.de."},                                // sharp s, kept by IDNA 2008
		{"-\u00fc.\u00fc-.example", "xn----eha.xn----dha.example."},      // only registration forbids these hyphens
		{"-a.r3---sn.m\u00fcnchen.de", "-a.r3---sn.xn--mnchen-3ya.de."},  // ASCII labels, as typed
		{"_dmarc.\u05d0\u05d1.example", "_dmarc.xn--4dbc.example."},      // beside a right-to-left label
		{"\u0915\u094d\u200d\u0937.example", "xn--11b2ezcw70k.example."}, // a joiner after a virama
		{"l\u00b7l.example", "xn--ll-0ea.example."},                      // allowed on lookup
		{"\u4f8b\u3048.\u30c6\u30b9\u30c8", "xn--r8jz45g.xn--zckzah."},
		// ASCII names are asked as typed.
		{"xn--mnchen-3ya.de", "xn--mnchen-3ya.de."},
		{"_dmarc.Example.COM", "_dmarc.Example.COM."},
	} {
		up := &recordingUpstream{answer: signedAnswer}
		h := newRecordingHandler(t, nil, up)
		jr := dohJSON(t, h, "type=A&name="+neturl.QueryEscape(tc.name))
		sent := up.sent()
		if len(sent) != 1 || sent[0].Question[0].Header().Name != tc.want {
			t.Errorf("%+q: upstream asked %v, want %s once", tc.name, sent, tc.want)
			continue
		}
		if len(jr.Question) != 1 || jr.Question[0].Name != tc.want || len(jr.Answer) == 0 {
			t.Errorf("%+q: reply %+v, want an answer to %s", tc.name, jr, tc.want)
		}
		dohJSON(t, h, "type=A&name="+strings.TrimSuffix(tc.want, "."))
		if n := len(up.sent()); n != 1 {
			t.Errorf("%+q: upstream asked %d times, want 1 (the ASCII form from cache)", tc.name, n)
		}
	}
}

// TestJSONParams_InvalidUnicodeName: a name with a label that must not be
// looked up (RFC 5891 s5.4) gets HTTP 400.
func TestJSONParams_InvalidUnicodeName(t *testing.T) {
	for _, name := range []string{
		"a\ufffd.example",                         // not allowed in a name
		"\xff.example",                            // not UTF-8
		"i\u2764.example",                         // a symbol
		"\U0001f4a9.example",                      // an emoji
		"\u0628\u0640\u0628.example",              // Arabic tatweel (RFC 5892 s2.6)
		"\u1100.example",                          // conjoining Hangul Jamo (RFC 5892 s2.9)
		"a\u20d0.example",                         // a mark for symbols (RFC 5892 s2.4)
		"ab--\u00fc.example",                      // "--" in the third and fourth positions
		"a\u00adb--\u00fc.example",                // the same once mapped
		"\u0301a.example",                         // a combining mark first
		"a\u200db.example",                        // a joiner out of context
		"a\u05d0.example",                         // mixed direction (RFC 5893)
		"a\u0870b.example",                        // the same, with a newer letter
		"\u05d01\u0661.example",                   // both kinds of digit (RFC 5893)
		"a_\u00fc.example",                        // an underscore in a Unicode label
		"a/\u00fc.example",                        // a slash in one
		"\u00ad.example",                          // maps to nothing
		"xn--zz\u00fc.example",                    // a malformed A-label
		strings.Repeat("\u00fc", 64) + ".example", // label over 63 characters
		strings.Repeat("\u00fc.", 600) + "example",
		strings.Repeat("\u00fc", 100000),
	} {
		_, status, _ := buildQueryFromJSONParams(neturl.Values{"name": {name}})
		if status != http.StatusBadRequest {
			t.Errorf("%+.20q: status %d, want 400", name, status)
		}
	}
}

// TestJSONReply_ClientSpelling: every JSON reply spells the queried name as its
// client did, in the question and as a record's owner, when the answer was
// cached for another spelling too (RFC 4343). Other names are left alone.
func TestJSONReply_ClientSpelling(t *testing.T) {
	up := &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		resp.RecursionAvailable = true
		resp.Answer = []dns.RR{
			&dns.CNAME{Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300}, CNAME: rdata.CNAME{Target: "Host.Example.NET."}},
			&dns.A{Hdr: dns.Header{Name: "Host.Example.NET.", Class: dns.ClassINET, TTL: 300}, A: rdata.A{Addr: netip.MustParseAddr("192.0.2.1")}},
		}
		return resp
	}}
	h := newRecordingHandler(t, nil, up)
	for _, name := range []string{"WWW.example.com", "www.example.com", "Www.Example.Com."} {
		want := strings.TrimSuffix(name, ".") + "."
		jr := dohJSON(t, h, "type=A&name="+name)
		if len(jr.Question) != 1 || jr.Question[0].Name != want {
			t.Errorf("%s: question %+v, want %s", name, jr.Question, want)
		}
		if len(jr.Answer) != 2 || jr.Answer[0].Name != want || jr.Answer[1].Name != "Host.Example.NET." {
			t.Errorf("%s: answer %+v, want owners %s and Host.Example.NET.", name, jr.Answer, want)
		}
	}
	if n := len(up.sent()); n != 1 {
		t.Fatalf("upstream asked %d times, want 1 (the others from cache)", n)
	}
}
