// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

// Record builders for the scrub tests, all class IN and TTL 300.

func hdr(name string) dns.Header { return dns.Header{Name: name, Class: dns.ClassINET, TTL: 300} }

func rrA(name, addr string) dns.RR {
	return &dns.A{Hdr: hdr(name), A: rdata.A{Addr: netip.MustParseAddr(addr)}}
}
func rrAAAA(name, addr string) dns.RR {
	return &dns.AAAA{Hdr: hdr(name), AAAA: rdata.AAAA{Addr: netip.MustParseAddr(addr)}}
}
func rrCNAME(name, target string) dns.RR {
	return &dns.CNAME{Hdr: hdr(name), CNAME: rdata.CNAME{Target: target}}
}
func rrDNAME(name, target string) dns.RR {
	return &dns.DNAME{Hdr: hdr(name), DNAME: rdata.DNAME{Target: target}}
}
func rrNS(name, ns string) dns.RR { return &dns.NS{Hdr: hdr(name), NS: rdata.NS{Ns: ns}} }
func rrMX(name, mx string) dns.RR {
	return &dns.MX{Hdr: hdr(name), MX: rdata.MX{Preference: 10, Mx: mx}}
}
func rrSRV(name, target string) dns.RR {
	return &dns.SRV{Hdr: hdr(name), SRV: rdata.SRV{Priority: 1, Weight: 1, Port: 443, Target: target}}
}
func rrHTTPS(name, target string) dns.RR {
	return &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr(name), SVCB: rdata.SVCB{Priority: 1, Target: target}}}
}
func rrSOA(name string) dns.RR {
	return &dns.SOA{Hdr: hdr(name), SOA: rdata.SOA{Ns: "ns." + name, Mbox: "host." + name, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300}}
}
func rrDS(name string) dns.RR {
	return &dns.DS{Hdr: hdr(name), DS: rdata.DS{KeyTag: 1, Algorithm: 8, DigestType: 2, Digest: "00"}}
}
func rrNSEC(name, next string) dns.RR {
	return &dns.NSEC{Hdr: hdr(name), NSEC: rdata.NSEC{NextDomain: next}}
}
func rrNSEC3(name string) dns.RR {
	return &dns.NSEC3{Hdr: hdr(name), NSEC3: rdata.NSEC3{Hash: 1, Iterations: 0, NextDomain: "abc"}}
}
func rrTXT(name, txt string) dns.RR {
	return &dns.TXT{Hdr: hdr(name), TXT: rdata.TXT{Txt: []string{txt}}}
}
func rrSIG(name string, covered uint16, signer string) dns.RR {
	return &dns.RRSIG{Hdr: hdr(name), RRSIG: rdata.RRSIG{TypeCovered: covered, Algorithm: 8, Labels: 2, OrigTTL: 300, SignerName: signer}}
}

// describe lists rrs as "owner TYPE[/covered]" for comparing sections.
func describe(rrs []dns.RR) []string {
	out := []string{}
	for _, rr := range rrs {
		s := strings.ToLower(rr.Header().Name) + " " + dns.TypeToString[dns.RRToType(rr)]
		if sig, ok := rr.(*dns.RRSIG); ok {
			s += "/" + dns.TypeToString[sig.TypeCovered]
		}
		out = append(out, s)
	}
	return out
}

type scrubCase struct {
	name              string
	qname             string
	qtype             uint16
	answer, ns, extra []dns.RR
	wantAns, wantNs   []string
	wantExtra         []string
}

var scrubCases = []scrubCase{
	{
		name: "plain answer untouched", qname: "www.example.com.", qtype: dns.TypeA,
		answer:  []dns.RR{rrA("www.example.com.", "192.0.2.1"), rrA("www.example.com.", "192.0.2.2")},
		wantAns: []string{"www.example.com. A", "www.example.com. A"},
	},
	{
		name: "unrelated answer record removed", qname: "www.example.com.", qtype: dns.TypeA,
		answer:  []dns.RR{rrA("www.example.com.", "192.0.2.1"), rrA("bank.example.net.", "203.0.113.66")},
		wantAns: []string{"www.example.com. A"},
	},
	{
		name: "other type at the name removed", qname: "www.example.com.", qtype: dns.TypeA,
		answer:  []dns.RR{rrA("www.example.com.", "192.0.2.1"), rrTXT("www.example.com.", "x")},
		wantAns: []string{"www.example.com. A"},
	},
	{
		name: "CNAME chain kept, case-insensitively, in any order", qname: "WWW.example.com.", qtype: dns.TypeA,
		answer: []dns.RR{
			rrA("edge.cdn.example.", "192.0.2.9"),
			rrCNAME("www.example.com.", "Alias.CDN.example."),
			rrCNAME("alias.cdn.example.", "edge.cdn.example."),
			rrA("evil.example.", "203.0.113.66"),
		},
		wantAns: []string{"edge.cdn.example. A", "www.example.com. CNAME", "alias.cdn.example. CNAME"},
	},
	{
		name: "CNAME query does not follow the chain", qname: "www.example.com.", qtype: dns.TypeCNAME,
		answer:  []dns.RR{rrCNAME("www.example.com.", "a.example.net."), rrCNAME("a.example.net.", "b.example.net.")},
		wantAns: []string{"www.example.com. CNAME"},
	},
	{
		name: "DNAME and its synthesized CNAME kept", qname: "www.old.example.", qtype: dns.TypeA,
		answer: []dns.RR{
			rrDNAME("old.example.", "new.example."),
			rrCNAME("www.old.example.", "www.new.example."),
			rrA("www.new.example.", "192.0.2.3"),
			rrDNAME("other.example.", "x.example."),
		},
		wantAns: []string{"old.example. DNAME", "www.old.example. CNAME", "www.new.example. A"},
	},
	{
		name: "DNAME query keeps the DNAME at the name", qname: "old.example.", qtype: dns.TypeDNAME,
		answer:  []dns.RR{rrDNAME("old.example.", "new.example.")},
		wantAns: []string{"old.example. DNAME"},
	},
	{
		name: "ANY keeps every type at the name", qname: "example.com.", qtype: dns.TypeANY,
		answer:  []dns.RR{rrA("example.com.", "192.0.2.1"), rrTXT("example.com.", "v"), rrMX("example.com.", "mx.example.com."), rrA("x.example.org.", "192.0.2.5")},
		wantAns: []string{"example.com. A", "example.com. TXT", "example.com. MX"},
	},
	{
		name: "RRSIG query keeps the RRSIGs at the name", qname: "example.com.", qtype: dns.TypeRRSIG,
		answer:  []dns.RR{rrSIG("example.com.", dns.TypeA, "example.com."), rrSIG("other.example.", dns.TypeA, "other.example.")},
		wantAns: []string{"example.com. RRSIG/A"},
	},
	{
		name: "signatures follow what they sign", qname: "www.example.com.", qtype: dns.TypeA,
		answer: []dns.RR{
			rrA("www.example.com.", "192.0.2.1"), rrSIG("www.example.com.", dns.TypeA, "example.com."),
			rrSIG("www.example.com.", dns.TypeTXT, "example.com."),
			rrA("evil.example.", "203.0.113.66"), rrSIG("evil.example.", dns.TypeA, "evil.example."),
		},
		wantAns: []string{"www.example.com. A", "www.example.com. RRSIG/A"},
	},
	{
		name: "NXDOMAIN proofs kept, a foreign zone's records removed", qname: "nope.example.com.", qtype: dns.TypeA,
		ns: []dns.RR{
			rrSOA("example.com."), rrSIG("example.com.", dns.TypeSOA, "example.com."),
			rrNSEC("example.com.", "a.example.com."), rrSIG("example.com.", dns.TypeNSEC, "example.com."),
			rrNSEC("mail.example.com.", "z.example.com."), rrSIG("mail.example.com.", dns.TypeNSEC, "example.com."),
			rrNS("bank.example.net.", "ns.evil.example."), rrSOA("evil.example."),
			rrNSEC("x.evil.example.", "y.evil.example."),
		},
		wantNs: []string{
			"example.com. SOA", "example.com. RRSIG/SOA",
			"example.com. NSEC", "example.com. RRSIG/NSEC",
			"mail.example.com. NSEC", "mail.example.com. RRSIG/NSEC",
		},
	},
	{
		name: "NSEC3 proofs within the zone kept", qname: "nope.example.com.", qtype: dns.TypeA,
		ns: []dns.RR{
			rrSOA("example.com."),
			rrNSEC3("abc123.example.com."), rrSIG("abc123.example.com.", dns.TypeNSEC3, "example.com."),
			rrNSEC3("abc123.example.net."),
		},
		wantNs: []string{"example.com. SOA", "abc123.example.com. NSEC3", "abc123.example.com. RRSIG/NSEC3"},
	},
	{
		name: "wildcard proof kept from the answer's signer", qname: "a.wild.example.com.", qtype: dns.TypeA,
		answer:  []dns.RR{rrA("a.wild.example.com.", "192.0.2.7"), rrSIG("a.wild.example.com.", dns.TypeA, "example.com.")},
		ns:      []dns.RR{rrNSEC("*.wild.example.com.", "z.example.com."), rrSIG("*.wild.example.com.", dns.TypeNSEC, "example.com.")},
		wantAns: []string{"a.wild.example.com. A", "a.wild.example.com. RRSIG/A"},
		wantNs:  []string{"*.wild.example.com. NSEC", "*.wild.example.com. RRSIG/NSEC"},
	},
	{
		name: "a signer off the chain proves nothing", qname: "www.example.com.", qtype: dns.TypeA,
		answer:  []dns.RR{rrA("www.example.com.", "192.0.2.1")},
		ns:      []dns.RR{rrNSEC("a.evil.example.", "b.evil.example."), rrSIG("a.evil.example.", dns.TypeNSEC, "evil.example.")},
		wantAns: []string{"www.example.com. A"},
	},
	{
		name: "NS and DS of the zone kept, of other zones removed", qname: "www.example.com.", qtype: dns.TypeA,
		answer: []dns.RR{rrA("www.example.com.", "192.0.2.1")},
		ns: []dns.RR{
			rrNS("example.com.", "ns1.example.com."), rrDS("example.com."),
			rrNS("example.org.", "ns1.example.org."), rrDS("child.www.example.com."),
		},
		extra: []dns.RR{
			rrA("ns1.example.com.", "192.0.2.53"), rrAAAA("ns1.example.com.", "2001:db8::53"),
			rrA("ns1.example.org.", "198.51.100.53"),
		},
		wantAns:   []string{"www.example.com. A"},
		wantNs:    []string{"example.com. NS", "example.com. DS"},
		wantExtra: []string{"ns1.example.com. A", "ns1.example.com. AAAA"},
	},
	{
		name: "glue for MX, SRV and HTTPS targets kept", qname: "example.com.", qtype: dns.TypeANY,
		answer: []dns.RR{
			rrMX("example.com.", "MX.example.com."), rrSRV("example.com.", "sip.example.com."),
			rrHTTPS("example.com.", "cdn.example.net."),
		},
		extra: []dns.RR{
			rrA("mx.example.com.", "192.0.2.25"), rrSIG("mx.example.com.", dns.TypeA, "example.com."),
			rrAAAA("sip.example.com.", "2001:db8::5"), rrA("cdn.example.net.", "192.0.2.80"),
			rrA("unrelated.example.", "203.0.113.1"), rrTXT("mx.example.com.", "x"),
		},
		wantAns: []string{"example.com. MX", "example.com. SRV", "example.com. HTTPS"},
		wantExtra: []string{
			"mx.example.com. A", "mx.example.com. RRSIG/A", "sip.example.com. AAAA", "cdn.example.net. A",
		},
	},
	{
		name: "HTTPS with target \".\" invites its own owner's addresses", qname: "example.com.", qtype: dns.TypeHTTPS,
		answer:    []dns.RR{rrHTTPS("example.com.", ".")},
		extra:     []dns.RR{rrA("example.com.", "192.0.2.1"), rrAAAA("example.com.", "2001:db8::1")},
		wantAns:   []string{"example.com. HTTPS"},
		wantExtra: []string{"example.com. A", "example.com. AAAA"},
	},
	{
		name: "escaped dot is part of a label", qname: `a\.example.com.`, qtype: dns.TypeA,
		answer:  []dns.RR{rrA(`a\.example.com.`, "192.0.2.1")},
		ns:      []dns.RR{rrSOA("com."), rrSOA("example.com.")},
		wantAns: []string{`a\.example.com. A`},
		wantNs:  []string{"com. SOA"},
	},
}

func TestScrub(t *testing.T) {
	for _, tc := range scrubCases {
		t.Run(tc.name, func(t *testing.T) {
			q := makeQuery(tc.qname, tc.qtype)
			resp := NewReply(q)
			resp.Answer = slices.Clone(tc.answer)
			resp.Ns = slices.Clone(tc.ns)
			resp.Extra = slices.Clone(tc.extra)
			before := len(resp.Answer) + len(resp.Ns) + len(resp.Extra)
			removed := Scrub(q, resp)
			for _, sec := range []struct {
				name      string
				got, want []string
			}{
				{"answer", describe(resp.Answer), tc.wantAns},
				{"authority", describe(resp.Ns), tc.wantNs},
				{"additional", describe(resp.Extra), tc.wantExtra},
			} {
				if sec.want == nil {
					sec.want = []string{}
				}
				if !slices.Equal(sec.got, sec.want) {
					t.Errorf("%s = %q, want %q", sec.name, sec.got, sec.want)
				}
			}
			if after := len(resp.Answer) + len(resp.Ns) + len(resp.Extra); removed != before-after {
				t.Errorf("returned %d removed, %d were", removed, before-after)
			}
		})
	}
}

// The OPT record and EDNS options are not records of a section and stay.
func TestScrub_KeepsEDNS(t *testing.T) {
	q := makeQuery("example.com.", dns.TypeA)
	resp := NewReply(q)
	resp.UDPSize = 1232
	resp.Pseudo = []dns.RR{&dns.EDE{InfoCode: dns.ExtendedErrorBlocked}}
	resp.Extra = []dns.RR{rrTXT("x.example.", "junk")}
	Scrub(q, resp)
	if len(resp.Pseudo) != 1 || resp.UDPSize != 1232 || len(resp.Extra) != 0 {
		t.Errorf("pseudo=%v udp=%d extra=%v, want EDNS kept and the junk removed", resp.Pseudo, resp.UDPSize, resp.Extra)
	}
}

func TestScrub_NilAndNoQuestion(t *testing.T) {
	q := makeQuery("example.com.", dns.TypeA)
	if n := Scrub(q, nil); n != 0 {
		t.Errorf("nil reply: removed %d", n)
	}
	resp := NewReply(q)
	resp.Answer = []dns.RR{rrA("x.example.", "192.0.2.1")}
	if n := Scrub(new(dns.Msg), resp); n != 0 || len(resp.Answer) != 1 {
		t.Errorf("no question: removed %d, answer %v; want it untouched", n, resp.Answer)
	}
}

// A chain longer than scrubMaxChain is followed only that far.
func TestScrub_LongChainBounded(t *testing.T) {
	q := makeQuery("c0.example.", dns.TypeA)
	resp := NewReply(q)
	n := scrubMaxChain + 10
	for i := range n {
		resp.Answer = append(resp.Answer, rrCNAME(fmt.Sprintf("c%d.example.", i), fmt.Sprintf("c%d.example.", i+1)))
	}
	Scrub(q, resp)
	if len(resp.Answer) != scrubMaxChain {
		t.Errorf("kept %d links, want %d", len(resp.Answer), scrubMaxChain)
	}
}

func TestAncestors(t *testing.T) {
	for name, want := range map[string][]string{
		"www.example.com.": {"www.example.com.", "example.com.", "com.", "."},
		"com.":             {"com.", "."},
		".":                {"."},
		"":                 {"."},
		`a\.b.example.`:    {`a\.b.example.`, "example.", "."},
		`a\046b.example.`:  {`a\046b.example.`, "example.", "."},
	} {
		var got []string
		for a := range ancestors(name) {
			got = append(got, a)
		}
		if !slices.Equal(got, want) {
			t.Errorf("ancestors(%q) = %q, want %q", name, got, want)
		}
	}
}

// FuzzScrub checks, on answers built from fuzzed parts, that Scrub only
// removes (what is left is a subsequence of the input, section by section),
// never removes the query name's own records of the query type, and that
// scrubbing again changes nothing.
func FuzzScrub(f *testing.F) {
	f.Add("www.example.com.", uint16(dns.TypeA), []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add("a.b.", uint16(dns.TypeANY), []byte{9, 8, 7, 200, 13, 77})
	f.Fuzz(func(t *testing.T, qname string, qtype uint16, plan []byte) {
		if !dnsutil.IsName(qname) || !dnsutil.IsFqdn(qname) || len(plan) > 256 {
			return
		}
		names := []string{qname, "x." + qname, "example.", "evil.example.", "ns." + qname, "."}
		q := dnsutil.SetQuestion(new(dns.Msg), qname, qtype)
		if q == nil || len(q.Question) != 1 {
			return // a type the library cannot make a question of
		}
		resp := NewReply(q)
		sections := []*[]dns.RR{&resp.Answer, &resp.Ns, &resp.Extra}
		for i := 0; i+1 < len(plan); i += 2 {
			owner := names[int(plan[i])%len(names)]
			target := names[int(plan[i+1])%len(names)]
			var rr dns.RR
			switch plan[i] % 11 {
			case 0:
				rr = rrA(owner, "192.0.2.1")
			case 1:
				rr = rrAAAA(owner, "2001:db8::1")
			case 2:
				rr = rrCNAME(owner, target)
			case 3:
				rr = rrDNAME(owner, target)
			case 4:
				rr = rrNS(owner, target)
			case 5:
				rr = rrSOA(owner)
			case 6:
				rr = rrNSEC(owner, target)
			case 7:
				rr = rrSIG(owner, uint16(plan[i+1])%60, target)
			case 8:
				rr = rrMX(owner, target)
			case 9:
				rr = rrHTTPS(owner, target)
			default:
				rr = rrTXT(owner, "t")
			}
			sec := sections[int(plan[i+1])%3]
			*sec = append(*sec, rr)
		}
		in := [][]dns.RR{slices.Clone(resp.Answer), slices.Clone(resp.Ns), slices.Clone(resp.Extra)}
		// The shortcut skips only answers the full scrub keeps whole.
		if scrubClean(resp, LowerName(qname), qtype) {
			full := resp.Copy()
			if n := scrubAll(full, LowerName(qname), qtype); n != 0 {
				t.Fatalf("scrubClean passed an answer the full scrub removes %d record(s) from: %v %v", n, describe(in[0]), describe(in[1]))
			}
		}
		Scrub(q, resp)
		out := [][]dns.RR{resp.Answer, resp.Ns, resp.Extra}
		for s := range out {
			if !isSubsequence(out[s], in[s]) {
				t.Fatalf("section %d: %v is not a subsequence of %v", s, describe(out[s]), describe(in[s]))
			}
		}
		lq := LowerName(qname)
		for _, rr := range in[0] {
			if LowerName(rr.Header().Name) == lq && dns.RRToType(rr) == qtype && qtype != dns.TypeRRSIG && !slices.Contains(resp.Answer, rr) {
				t.Fatalf("removed %s, a record of the query type at the query name", describe([]dns.RR{rr}))
			}
		}
		again := [][]dns.RR{slices.Clone(resp.Answer), slices.Clone(resp.Ns), slices.Clone(resp.Extra)}
		if n := Scrub(q, resp); n != 0 {
			t.Fatalf("a second scrub removed %d more: %v", n, again)
		}
	})
}

// The common answers take the shortcut and allocate nothing.
func TestScrub_CleanAnswerIsFree(t *testing.T) {
	q := makeQuery("www.example.com.", dns.TypeA)
	resp := NewReply(q)
	resp.Answer = []dns.RR{rrA("www.example.com.", "192.0.2.1"), rrSIG("www.example.com.", dns.TypeA, "example.com.")}
	nq := makeQuery("nx.example.com.", dns.TypeAAAA)
	neg := NewReply(nq)
	neg.Ns = []dns.RR{rrSOA("example.com.")}
	for qm, m := range map[*dns.Msg]*dns.Msg{q: resp, nq: neg} {
		if allocs := testing.AllocsPerRun(100, func() { Scrub(qm, m) }); allocs != 0 {
			t.Errorf("Scrub of a clean answer allocates %.0f times", allocs)
		}
	}
	if n := Scrub(q, resp); n != 0 || len(resp.Answer) != 2 {
		t.Errorf("removed %d from a clean answer", n)
	}
	if n := Scrub(nq, neg); n != 0 || len(neg.Ns) != 1 {
		t.Errorf("removed %d from a clean negative answer", n)
	}

	// A signature without what it signs does not take the shortcut, and
	// goes as it would without it (found by FuzzScrub).
	dq := makeQuery(".", dns.TypeDNSKEY)
	orphan := NewReply(dq)
	orphan.Answer = []dns.RR{rrSIG(".", dns.TypeDNSKEY, ".")}
	if scrubClean(orphan, ".", dns.TypeDNSKEY) {
		t.Error("an unsigned-for signature took the shortcut")
	}
	if n := Scrub(dq, orphan); n != 1 {
		t.Errorf("removed %d, want the lone signature", n)
	}
}

// isSubsequence reports whether sub holds records of all in their order.
func isSubsequence(sub, all []dns.RR) bool {
	i := 0
	for _, rr := range all {
		if i < len(sub) && sub[i] == rr {
			i++
		}
	}
	return i == len(sub)
}

// BenchmarkScrub measures a typical CDN answer: a two-link CNAME chain with
// signatures and authority proofs.
func BenchmarkScrub(b *testing.B) {
	q := makeQuery("www.example.com.", dns.TypeA)
	answer := []dns.RR{
		rrCNAME("www.example.com.", "alias.cdn.example."), rrSIG("www.example.com.", dns.TypeCNAME, "example.com."),
		rrCNAME("alias.cdn.example.", "edge.cdn.example."),
		rrA("edge.cdn.example.", "192.0.2.9"), rrA("edge.cdn.example.", "192.0.2.10"),
	}
	ns := []dns.RR{rrNS("cdn.example.", "ns1.cdn.example.")}
	extra := []dns.RR{rrA("ns1.cdn.example.", "192.0.2.53")}
	b.ReportAllocs()
	for b.Loop() {
		resp := NewReply(q)
		resp.Answer = slices.Clone(answer)
		resp.Ns = slices.Clone(ns)
		resp.Extra = slices.Clone(extra)
		Scrub(q, resp)
	}
}
