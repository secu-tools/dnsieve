// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

// =============================================================================
// Parsing
// =============================================================================

func mustParse(t *testing.T, entries ...string) *BlockSignals {
	t.Helper()
	s, err := ParseBlockSignals(entries)
	if err != nil {
		t.Fatalf("ParseBlockSignals(%q): %v", entries, err)
	}
	return s
}

func TestParseBlockSignals_AbsentOrEmptyIsDefault(t *testing.T) {
	for _, entries := range [][]string{nil, {}} {
		s, err := ParseBlockSignals(entries)
		if err != nil {
			t.Fatalf("ParseBlockSignals(%v): %v", entries, err)
		}
		if !slices.Equal(s.Names(), DefaultBlockSignalNames) {
			t.Errorf("ParseBlockSignals(%v).Names()=%v, want %v", entries, s.Names(), DefaultBlockSignalNames)
		}
	}
}

func TestParseBlockSignals_DefaultKeyword(t *testing.T) {
	s := mustParse(t, "default")
	if !slices.Equal(s.Names(), DefaultBlockSignalNames) {
		t.Errorf("Names()=%v, want %v", s.Names(), DefaultBlockSignalNames)
	}
}

// "default" can be extended, keeps its position, and a signal it already
// holds is kept once.
func TestParseBlockSignals_DefaultExtendedAndDeduped(t *testing.T) {
	s := mustParse(t, "ede:18", "default", "refused", "ip:146.112.61.104/29")
	want := append(append([]string{"ede:18"}, DefaultBlockSignalNames...), "ip:146.112.61.104/29")
	if !slices.Equal(s.Names(), want) {
		t.Errorf("Names()=%v, want %v", s.Names(), want)
	}
}

func TestParseBlockSignals_None(t *testing.T) {
	s := mustParse(t, "none")
	if got := s.Names(); !slices.Equal(got, []string{"none"}) {
		t.Errorf("Names()=%v, want [none]", got)
	}
	if s.String() != "none" {
		t.Errorf("String()=%q, want none", s.String())
	}
	// Spelled differently, still none.
	if got := mustParse(t, "  NONE ").Names(); !slices.Equal(got, []string{"none"}) {
		t.Errorf("Names()=%v, want [none]", got)
	}
}

func TestBlockSignals_NilIsDefault_NoBlockSignalsIsNone(t *testing.T) {
	var nilSet *BlockSignals
	if !slices.Equal(nilSet.Names(), DefaultBlockSignalNames) {
		t.Errorf("nil Names()=%v, want default", nilSet.Names())
	}
	if !slices.Equal(NoBlockSignals().Names(), []string{"none"}) {
		t.Errorf("NoBlockSignals().Names()=%v, want [none]", NoBlockSignals().Names())
	}
	if DefaultBlockSignals().String() != strings.Join(DefaultBlockSignalNames, ", ") {
		t.Errorf("DefaultBlockSignals().String()=%q", DefaultBlockSignals().String())
	}
}

// Every accepted spelling, and the canonical name it is reported under.
func TestParseBlockSignals_CanonicalNames(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"null_ip", "null_ip"},
		{"NULL_IP", "null_ip"},
		{"  nxdomain  ", "nxdomain"},
		{"nxdomain_no_soa", "nxdomain_no_soa"},
		{"nodata", "nodata"},
		{"refused", "refused"},
		{"servfail", "servfail"},
		// ip: addresses and prefixes
		{"ip:0.0.0.0", "ip:0.0.0.0"},
		{"ip:::", "ip:::"},
		{"ip:::0", "ip:::"},
		{"ip:0:0:0:0:0:0:0:0", "ip:::"},
		{"ip:127.0.0.1", "ip:127.0.0.1"},
		{"ip:93.184.216.34", "ip:93.184.216.34"},
		{"ip:2001:DB8::1", "ip:2001:db8::1"},
		{"ip:10.1.2.3/8", "ip:10.0.0.0/8"},
		{"ip:146.112.61.104/29", "ip:146.112.61.104/29"},
		{"ip:192.0.2.1/32", "ip:192.0.2.1"},
		{"ip:2001:db8::/32", "ip:2001:db8::/32"},
		{"ip: 192.0.2.7", "ip:192.0.2.7"},
		{"ip:::ffff:146.112.61.104", "ip:146.112.61.104"},
		{"ip:::ffff:10.1.2.3/104", "ip:10.0.0.0/8"},
		{"ip:::ffff:0:0/96", "ip:0.0.0.0/0"},
		{"ip:::ffff:0:0/80", "ip:::/80"},
		// rcode: names (case-insensitive) and numbers
		{"rcode:refused", "rcode:refused"},
		{"rcode:REFUSED", "rcode:refused"},
		{"rcode:5", "rcode:refused"},
		{"rcode:formerr", "rcode:formerr"},
		{"rcode:notimp", "rcode:notimpl"},
		{"rcode:NOTIMPL", "rcode:notimpl"},
		{"rcode:0", "rcode:noerror"},
		{"rcode:23", "rcode:badcookie"},
		{"rcode:4095", "rcode:4095"},
		// ede:
		{"ede:0", "ede:0"},
		{"ede:15", "ede:15"},
		{"ede:018", "ede:18"},
		{"ede:65535", "ede:65535"},
		// cname:
		{"cname:block.example", "cname:block.example"},
		{"cname:Block.Example.", "cname:block.example"},
		{"cname:xn--bcher-kva.example", "cname:xn--bcher-kva.example"},
		// IDN target given in Unicode is stored in its ASCII (Punycode) form.
		{"cname:b\u00fccher.example", "cname:xn--bcher-kva.example"},
		// Combinations keep their order and canonicalize each part.
		{"servfail+ede:18", "servfail+ede:18"},
		{"SERVFAIL + EDE:18", "servfail+ede:18"},
		{"nxdomain+nxdomain_no_soa", "nxdomain+nxdomain_no_soa"},
		{"refused+rcode:5", "refused+rcode:refused"},
		{"null_ip+ede:17+ip:0.0.0.0", "null_ip+ede:17+ip:0.0.0.0"},
	}
	for _, tt := range tests {
		s, err := ParseBlockSignals([]string{tt.in})
		if err != nil {
			t.Errorf("ParseBlockSignals(%q): %v", tt.in, err)
			continue
		}
		if got := s.Names(); !slices.Equal(got, []string{tt.want}) {
			t.Errorf("ParseBlockSignals(%q).Names()=%v, want [%s]", tt.in, got, tt.want)
		}
	}
}

func TestParseBlockSignals_Dedup(t *testing.T) {
	s := mustParse(t, "refused", "REFUSED", " refused ", "ip:0.0.0.0/32", "ip:0.0.0.0")
	if got := s.Names(); !slices.Equal(got, []string{"refused", "ip:0.0.0.0"}) {
		t.Errorf("Names()=%v, want [refused ip:0.0.0.0]", got)
	}
}

func TestParseBlockSignals_Errors(t *testing.T) {
	tests := []struct {
		entries []string
		want    string // substring of the error
	}{
		{[]string{""}, "empty signal"},
		{[]string{"   "}, "empty signal"},
		{[]string{"+"}, "empty condition"},
		{[]string{"refused+"}, "empty condition"},
		{[]string{"+refused"}, "empty condition"},
		{[]string{"refused++ede:15"}, "empty condition"},
		{[]string{"blocked"}, "unknown signal"},
		{[]string{"nx_domain"}, "unknown signal"},
		{[]string{"0.0.0.0"}, "unknown signal"},
		{[]string{"ip:"}, "needs an address"},
		{[]string{"ip:not-an-ip"}, "invalid ip address"},
		{[]string{"ip:1.2.3.4/33"}, "invalid ip prefix"},
		{[]string{"ip:1.2.3/24"}, "invalid ip prefix"},
		{[]string{"ip:fe80::1%eth0"}, "zone"},
		{[]string{"ip:1.2.3.4.5"}, "invalid ip address"},
		{[]string{"rcode:"}, "needs a name or number"},
		{[]string{"rcode:BOGUS"}, "unknown rcode"},
		{[]string{"rcode:4096"}, "out of range"},
		{[]string{"rcode:99999"}, "out of range"},
		{[]string{"rcode:-1"}, "unknown rcode"},
		{[]string{"ede:"}, "info code"},
		{[]string{"ede:-1"}, "info code"},
		{[]string{"ede:+15"}, "info code"},
		{[]string{"ede:65536"}, "info code"},
		{[]string{"ede:blocked"}, "info code"},
		{[]string{"ede:1.5"}, "info code"},
		{[]string{"cname:"}, "needs a domain"},
		{[]string{"cname:."}, "needs a domain"},
		{[]string{"cname:a..b"}, "invalid cname domain"},
		{[]string{"cname:.."}, "invalid cname domain"},
		{[]string{"cname:" + strings.Repeat("\u00e9", 70) + ".example"}, "invalid cname domain"},
		{[]string{"cname:" + strings.Repeat("a.", 127) + "example"}, "invalid cname domain"},
		{[]string{"cname:.block.example"}, "invalid cname domain"},
		{[]string{"cname:" + strings.Repeat("a", 64) + ".example"}, "invalid cname domain"},
		{[]string{"default+refused"}, "cannot be joined"},
		{[]string{"refused+none"}, "cannot be joined"},
		{[]string{"none", "refused"}, "must be the only entry"},
		{[]string{"none", "none"}, "must be the only entry"},
		{[]string{"default", "none"}, "must be the only entry"},
		{[]string{"refused+nxdomain"}, "different rcodes"},
		{[]string{"nodata+nxdomain_no_soa"}, "different rcodes"},
		{[]string{"servfail+rcode:5"}, "different rcodes"},
		{[]string{"nodata+refused"}, "different rcodes"},
		{[]string{"rcode:noerror+nxdomain"}, "different rcodes"},
	}
	for _, tt := range tests {
		s, err := ParseBlockSignals(tt.entries)
		if err == nil {
			t.Errorf("ParseBlockSignals(%q) = %v, want an error containing %q", tt.entries, s.Names(), tt.want)
			continue
		}
		if s != nil {
			t.Errorf("ParseBlockSignals(%q): a failed parse must return a nil set", tt.entries)
		}
		if !strings.Contains(err.Error(), tt.want) {
			t.Errorf("ParseBlockSignals(%q) error = %q, want it to contain %q", tt.entries, err, tt.want)
		}
	}
}

// Conditions that agree on the rcode, or imply none, combine fine.
func TestParseBlockSignals_CompatibleCombinations(t *testing.T) {
	for _, entry := range []string{
		"nxdomain+nxdomain_no_soa",
		"rcode:3+nxdomain_no_soa",
		"nodata+rcode:noerror",
		"refused+ede:15",
		"servfail+ede:18",
		"null_ip+ip:0.0.0.0",
		"cname:block.example+ede:17",
		"ede:15+ede:17",
	} {
		if _, err := ParseBlockSignals([]string{entry}); err != nil {
			t.Errorf("ParseBlockSignals(%q): %v", entry, err)
		}
	}
}

// Every invalid entry is reported, each with its index and spelling.
func TestParseBlockSignals_ReportsEveryInvalidEntry(t *testing.T) {
	_, err := ParseBlockSignals([]string{"refused", "bogus", "ede:15", "ip:x"})
	if err == nil {
		t.Fatal("want an error")
	}
	msg := err.Error()
	for _, want := range []string{`block_signals[1] "bogus"`, `block_signals[3] "ip:x"`} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %s", msg, want)
		}
	}
	if strings.Contains(msg, "block_signals[0]") || strings.Contains(msg, "block_signals[2]") {
		t.Errorf("error %q mentions a valid entry", msg)
	}
}

func TestBlockSignals_Warnings(t *testing.T) {
	risky := []string{"nodata", "nxdomain", "rcode:nxdomain", "rcode:3", "servfail", "rcode:servfail", "rcode:noerror", "ip:0.0.0.0/0", "ip:::/0"}
	for _, entry := range risky {
		w := mustParse(t, entry).Warnings()
		if len(w) != 1 || !strings.Contains(w[0], entry[:3]) {
			t.Errorf("Warnings(%q)=%v, want one warning", entry, w)
		}
	}
	safe := [][]string{
		nil,
		{"default"},
		{"none"},
		{"refused"},
		{"nxdomain_no_soa"},
		{"nxdomain+ede:17"},
		{"servfail+ede:18"},
		{"nodata+ede:17"},
		{"ip:0.0.0.0"},
		{"ip:146.112.61.104/29"},
		{"rcode:formerr"},
		{"cname:block.example"},
	}
	for _, entries := range safe {
		if w := mustParse(t, entries...).Warnings(); len(w) != 0 {
			t.Errorf("Warnings(%q)=%v, want none", entries, w)
		}
	}
	// One warning per risky signal, naming it.
	w := mustParse(t, "nodata", "refused", "servfail").Warnings()
	if len(w) != 2 || !strings.Contains(w[0], `"nodata"`) || !strings.Contains(w[1], `"servfail"`) {
		t.Errorf("Warnings=%v, want nodata and servfail", w)
	}
}

// =============================================================================
// Matching
// =============================================================================

func aRR(name, addr string) *dns.A {
	return &dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, A: rdata.A{Addr: netip.MustParseAddr(addr)}}
}

func aaaaRR(name, addr string) *dns.AAAA {
	return &dns.AAAA{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, AAAA: rdata.AAAA{Addr: netip.MustParseAddr(addr)}}
}

func cnameRR(name, target string) *dns.CNAME {
	return &dns.CNAME{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 60}, CNAME: rdata.CNAME{Target: target}}
}

// msgSpec builds a response for the matching table.
type msgSpec struct {
	qtype  uint16
	rcode  uint16
	answer []dns.RR
	soa    bool
	ede    []uint16
}

func (m msgSpec) build() *dns.Msg {
	qtype := m.qtype
	if qtype == 0 {
		qtype = dns.TypeA
	}
	resp := makeReply(makeQuery("q.example.com", qtype), int(m.rcode), m.answer...)
	if m.soa {
		resp.Ns = append(resp.Ns, testSOA("example.com."))
	}
	for _, code := range m.ede {
		withEDE(resp, code)
	}
	return resp
}

const qn = "q.example.com."

func TestBlockSignals_Matching(t *testing.T) {
	tests := []struct {
		name    string
		signals []string
		msg     msgSpec
		want    string // matched signal, "" for no block
	}{
		// null_ip
		{"null_ip A 0.0.0.0", []string{"null_ip"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}, "null_ip"},
		{"null_ip AAAA ::", []string{"null_ip"}, msgSpec{qtype: dns.TypeAAAA, answer: []dns.RR{aaaaRR(qn, "::")}}, "null_ip"},
		{"null_ip real A", []string{"null_ip"}, msgSpec{answer: []dns.RR{aRR(qn, "93.184.216.34")}}, ""},
		{"null_ip 127.0.0.1 is not null", []string{"null_ip"}, msgSpec{answer: []dns.RR{aRR(qn, "127.0.0.1")}}, ""},
		{"null_ip one of several", []string{"null_ip"}, msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1"), aRR(qn, "0.0.0.0")}}, "null_ip"},

		// ip: exact addresses, real IPs and prefixes
		{"ip exact 0.0.0.0", []string{"ip:0.0.0.0"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}, "ip:0.0.0.0"},
		{"ip exact ::", []string{"ip:::"}, msgSpec{qtype: dns.TypeAAAA, answer: []dns.RR{aaaaRR(qn, "::")}}, "ip:::"},
		{"ip :: does not match 0.0.0.0", []string{"ip:::"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}, ""},
		{"ip loopback sinkhole", []string{"ip:127.0.0.1"}, msgSpec{answer: []dns.RR{aRR(qn, "127.0.0.1")}}, "ip:127.0.0.1"},
		{"ip real block page", []string{"ip:185.228.168.254"}, msgSpec{answer: []dns.RR{aRR(qn, "185.228.168.254")}}, "ip:185.228.168.254"},
		{"ip real address other", []string{"ip:185.228.168.254"}, msgSpec{answer: []dns.RR{aRR(qn, "185.228.168.253")}}, ""},
		{"ip prefix inside", []string{"ip:146.112.61.104/29"}, msgSpec{answer: []dns.RR{aRR(qn, "146.112.61.110")}}, "ip:146.112.61.104/29"},
		{"ip prefix outside", []string{"ip:146.112.61.104/29"}, msgSpec{answer: []dns.RR{aRR(qn, "146.112.61.112")}}, ""},
		{"ip v6 prefix", []string{"ip:2001:db8::/32"}, msgSpec{qtype: dns.TypeAAAA, answer: []dns.RR{aaaaRR(qn, "2001:db8:1::5")}}, "ip:2001:db8::/32"},
		{"ip v4-mapped AAAA matches v4 signal", []string{"ip:127.0.0.1"}, msgSpec{qtype: dns.TypeAAAA, answer: []dns.RR{aaaaRR(qn, "::ffff:127.0.0.1")}}, "ip:127.0.0.1"},
		{"ip v4-mapped signal matches A", []string{"ip:::ffff:146.112.61.104"}, msgSpec{answer: []dns.RR{aRR(qn, "146.112.61.104")}}, "ip:146.112.61.104"},
		{"ip v4-mapped prefix matches A", []string{"ip:::ffff:146.112.61.104/125"}, msgSpec{answer: []dns.RR{aRR(qn, "146.112.61.110")}}, "ip:146.112.61.104/29"},
		{"ip v4 signal ignores other AAAA", []string{"ip:0.0.0.0/8"}, msgSpec{qtype: dns.TypeAAAA, answer: []dns.RR{aaaaRR(qn, "2001:db8::1")}}, ""},
		{"ip in authority is ignored", []string{"ip:0.0.0.0"}, msgSpec{rcode: dns.RcodeSuccess}, ""},

		// cname:
		{"cname exact", []string{"cname:block.example"}, msgSpec{answer: []dns.RR{cnameRR(qn, "block.example.")}}, "cname:block.example"},
		{"cname subdomain", []string{"cname:block.example"}, msgSpec{answer: []dns.RR{cnameRR(qn, "page.Block.Example.")}}, "cname:block.example"},
		{"cname suffix but not subdomain", []string{"cname:block.example"}, msgSpec{answer: []dns.RR{cnameRR(qn, "notblock.example.")}}, ""},
		{"cname other target", []string{"cname:block.example"}, msgSpec{answer: []dns.RR{cnameRR(qn, "cdn.example.")}}, ""},
		{"cname IDN target", []string{"cname:b\u00fccher.example"}, msgSpec{answer: []dns.RR{cnameRR(qn, "xn--bcher-kva.example.")}}, "cname:xn--bcher-kva.example"},

		// rcode keywords
		{"nxdomain any", []string{"nxdomain"}, msgSpec{rcode: dns.RcodeNameError, soa: true}, "nxdomain"},
		{"nxdomain_no_soa without SOA", []string{"nxdomain_no_soa"}, msgSpec{rcode: dns.RcodeNameError}, "nxdomain_no_soa"},
		{"nxdomain_no_soa with SOA", []string{"nxdomain_no_soa"}, msgSpec{rcode: dns.RcodeNameError, soa: true}, ""},
		{"nodata empty", []string{"nodata"}, msgSpec{rcode: dns.RcodeSuccess, soa: true}, "nodata"},
		{"nodata with answer", []string{"nodata"}, msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}}, ""},
		{"nodata not NXDOMAIN", []string{"nodata"}, msgSpec{rcode: dns.RcodeNameError}, ""},
		{"refused", []string{"refused"}, msgSpec{rcode: dns.RcodeRefused}, "refused"},
		{"servfail", []string{"servfail"}, msgSpec{rcode: dns.RcodeServerFailure}, "servfail"},
		{"rcode:formerr", []string{"rcode:formerr"}, msgSpec{rcode: dns.RcodeFormatError}, "rcode:formerr"},
		{"rcode:notimp", []string{"rcode:notimp"}, msgSpec{rcode: dns.RcodeNotImplemented}, "rcode:notimpl"},
		{"rcode:23 badcookie", []string{"rcode:23"}, msgSpec{rcode: dns.RcodeBadCookie}, "rcode:badcookie"},

		// ede:
		{"ede:18 on REFUSED", []string{"ede:18"}, msgSpec{rcode: dns.RcodeRefused, ede: []uint16{18}}, "ede:18"},
		{"ede:18 absent", []string{"ede:18"}, msgSpec{rcode: dns.RcodeRefused}, ""},
		{"ede:18 other code", []string{"ede:18"}, msgSpec{rcode: dns.RcodeRefused, ede: []uint16{15}}, ""},
		{"ede second option", []string{"ede:17"}, msgSpec{ede: []uint16{3, 17}}, "ede:17"},
		{"ede:0 Other", []string{"ede:0"}, msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{0}}, "ede:0"},
		{"ede private-use code", []string{"ede:49152"}, msgSpec{ede: []uint16{49152}}, "ede:49152"},

		// combinations: every part must match
		{"servfail+ede:18 both", []string{"servfail+ede:18"}, msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{18}}, "servfail+ede:18"},
		{"servfail+ede:18 wrong rcode", []string{"servfail+ede:18"}, msgSpec{rcode: dns.RcodeRefused, ede: []uint16{18}}, ""},
		{"servfail+ede:18 wrong ede", []string{"servfail+ede:18"}, msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{15}}, ""},
		{"nxdomain+ede:17 genuine-looking", []string{"nxdomain+ede:17"}, msgSpec{rcode: dns.RcodeNameError, soa: true, ede: []uint16{17}}, "nxdomain+ede:17"},
		{"nxdomain+ede:17 no ede", []string{"nxdomain+ede:17"}, msgSpec{rcode: dns.RcodeNameError, soa: true}, ""},
		{"nodata+ede:17 AdGuard", []string{"nodata+ede:17"}, msgSpec{qtype: dns.TypeTXT, soa: true, ede: []uint16{17}}, "nodata+ede:17"},
		{"null_ip+ede:16", []string{"null_ip+ede:16"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}, ede: []uint16{16}}, "null_ip+ede:16"},
		{"null_ip+ede:16 no ede", []string{"null_ip+ede:16"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}, ""},

		// several signals: any one matching is a block, the first in
		// configured order is reported
		{"any of several", []string{"refused", "nxdomain"}, msgSpec{rcode: dns.RcodeNameError, soa: true}, "nxdomain"},
		{"first match reported", []string{"ede:17", "null_ip"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}, ede: []uint16{17}}, "ede:17"},
		{"first match reported reversed", []string{"null_ip", "ede:17"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}, ede: []uint16{17}}, "null_ip"},
		{"none of several", []string{"refused", "ede:18", "ip:192.0.2.9"}, msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}}, ""},

		// default set
		{"default ede:16", nil, msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}, ede: []uint16{16}}, "ede:16"},
		{"default refused", nil, msgSpec{rcode: dns.RcodeRefused}, "refused"},
		{"default nxdomain_no_soa", nil, msgSpec{rcode: dns.RcodeNameError}, "nxdomain_no_soa"},
		{"default genuine NXDOMAIN", nil, msgSpec{rcode: dns.RcodeNameError, soa: true}, ""},
		{"default ede:18 not a block", nil, msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{18}}, ""},

		// none
		{"none refused", []string{"none"}, msgSpec{rcode: dns.RcodeRefused}, ""},
		{"none null_ip", []string{"none"}, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}, ""},
		{"none ede:15", []string{"none"}, msgSpec{rcode: dns.RcodeNameError, ede: []uint16{15}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mustParse(t, tt.signals...)
			result := s.Inspect(tt.msg.build())
			if got := result.BlockSignal; got != tt.want {
				t.Errorf("BlockSignal=%q, want %q", got, tt.want)
			}
			if result.Blocked != (tt.want != "") {
				t.Errorf("Blocked=%v, want %v", result.Blocked, tt.want != "")
			}
			if result.Blocked && result.ServFail {
				t.Error("a block must not also be a failure")
			}
		})
	}
}

// A response that matches no signal passes: NOERROR and NXDOMAIN are
// answers, every other rcode is a failure. This holds whatever the response
// would have meant to the default set.
// The suggested signals for each provider, checked against the responses
// those providers were seen to send for blocked and normal names.
func TestBlockSignals_ProviderResponses(t *testing.T) {
	quad9 := []string{"ede:15", "ede:16", "ede:17", "nxdomain_no_soa"}
	cloudflare := []string{"ede:15", "ede:16", "ede:17", "null_ip", "refused"}
	nextdns := []string{"ede:15", "ede:16", "ede:17", "null_ip"}
	nodata := msgSpec{qtype: dns.TypeMX, soa: true}
	nxdomain := msgSpec{rcode: dns.RcodeNameError, soa: true}
	tests := []struct {
		name    string
		signals []string
		msg     msgSpec
		blocked bool
	}{
		{"quad9 block", quad9, msgSpec{rcode: dns.RcodeNameError, ede: []uint16{17}}, true},
		{"quad9 nxdomain", quad9, nxdomain, false},
		{"quad9 nodata", quad9, nodata, false},
		{"cloudflare A block", cloudflare, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}, ede: []uint16{16}}, true},
		{"cloudflare AAAA block", cloudflare, msgSpec{qtype: dns.TypeAAAA, answer: []dns.RR{aaaaRR(qn, "::")}, ede: []uint16{16}}, true},
		{"cloudflare MX block", cloudflare, msgSpec{qtype: dns.TypeMX, rcode: dns.RcodeRefused}, true},
		{"cloudflare HTTPS block", cloudflare, msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}, ede: []uint16{16}}, true},
		{"cloudflare nxdomain", cloudflare, nxdomain, false},
		{"cloudflare nodata", cloudflare, nodata, false},
		{"nextdns A block", nextdns, msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}, ede: []uint16{17}}, true},
		{"nextdns MX block", nextdns, msgSpec{qtype: dns.TypeMX, ede: []uint16{17}}, true},
		{"nextdns nxdomain", nextdns, nxdomain, false},
		{"nextdns nodata", nextdns, nodata, false},
		{"nextdns answer", nextdns, msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := mustParse(t, tt.signals...).Inspect(tt.msg.build())
			if r.Blocked != tt.blocked {
				t.Errorf("Blocked=%v (signal %q), want %v", r.Blocked, r.BlockSignal, tt.blocked)
			}
			if r.ServFail {
				t.Error("treated as an upstream failure")
			}
		})
	}
}

func TestBlockSignals_UnmatchedPasses(t *testing.T) {
	s := mustParse(t, "ede:18")

	tests := []struct {
		name         string
		msg          msgSpec
		wantServFail bool
		wantNX       bool
	}{
		{"REFUSED without EDE", msgSpec{rcode: dns.RcodeRefused}, true, false},
		{"SERVFAIL", msgSpec{rcode: dns.RcodeServerFailure}, true, false},
		{"SERVFAIL+EDE 15", msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{15}}, true, false},
		{"FORMERR", msgSpec{rcode: dns.RcodeFormatError}, true, false},
		{"BADCOOKIE", msgSpec{rcode: dns.RcodeBadCookie}, true, false},
		{"NXDOMAIN without SOA", msgSpec{rcode: dns.RcodeNameError}, false, true},
		{"NXDOMAIN with EDE 15", msgSpec{rcode: dns.RcodeNameError, ede: []uint16{15}}, false, true},
		{"A 0.0.0.0", msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}, false, false},
		{"NODATA with EDE 17", msgSpec{soa: true, ede: []uint16{17}}, false, false},
		{"real answer", msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}}, false, false},
	}
	for _, tt := range tests {
		result := s.Inspect(tt.msg.build())
		if result.Blocked || result.BlockSignal != "" {
			t.Errorf("%s: Blocked=%v signal=%q, want a pass", tt.name, result.Blocked, result.BlockSignal)
		}
		if result.ServFail != tt.wantServFail {
			t.Errorf("%s: ServFail=%v, want %v", tt.name, result.ServFail, tt.wantServFail)
		}
		if result.NXDomain != tt.wantNX {
			t.Errorf("%s: NXDomain=%v, want %v", tt.name, result.NXDomain, tt.wantNX)
		}
	}
}

// TC=1, a foreign opcode and a nil message are failures before any signal is
// consulted, even one that would match.
func TestBlockSignals_FailuresBeforeSignals(t *testing.T) {
	s := mustParse(t, "null_ip", "refused", "rcode:noerror")

	tc := msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}.build()
	tc.Truncated = true
	if r := s.Inspect(tc); !r.ServFail || r.Blocked {
		t.Errorf("TC=1: ServFail=%v Blocked=%v, want a failure", r.ServFail, r.Blocked)
	}

	op := msgSpec{rcode: dns.RcodeRefused}.build()
	op.Opcode = dns.OpcodeUpdate
	if r := s.Inspect(op); !r.ServFail || r.Blocked {
		t.Errorf("opcode UPDATE: ServFail=%v Blocked=%v, want a failure", r.ServFail, r.Blocked)
	}

	if r := s.Inspect(nil); !r.ServFail || r.Blocked {
		t.Errorf("nil: ServFail=%v Blocked=%v, want a failure", r.ServFail, r.Blocked)
	}
	if r := NoBlockSignals().Inspect(nil); !r.ServFail {
		t.Error("nil with no signals must be a failure")
	}
}

// A signal on a failure rcode makes it a block, not a failure, and keeps the
// raw rcode.
func TestBlockSignals_SignalOnFailureRcode(t *testing.T) {
	r := mustParse(t, "servfail").Inspect(msgSpec{rcode: dns.RcodeServerFailure}.build())
	if !r.Blocked || r.ServFail || r.Rcode != dns.RcodeServerFailure {
		t.Errorf("servfail signal: Blocked=%v ServFail=%v Rcode=%d", r.Blocked, r.ServFail, r.Rcode)
	}
}

func TestBlockSignals_BlockedNXDomainAndDNSSECFlags(t *testing.T) {
	nx := msgSpec{rcode: dns.RcodeNameError, soa: true}.build()
	nx.AuthenticatedData = true
	r := mustParse(t, "nxdomain").Inspect(nx)
	if !r.Blocked || !r.NXDomain || !r.HasDNSSEC {
		t.Errorf("blocked NXDOMAIN AD=1: Blocked=%v NXDomain=%v HasDNSSEC=%v, want all true", r.Blocked, r.NXDomain, r.HasDNSSEC)
	}

	ref := msgSpec{rcode: dns.RcodeRefused}.build()
	if r := mustParse(t, "refused").Inspect(ref); r.NXDomain {
		t.Error("blocked REFUSED must not set NXDomain")
	}
}

// The default set gives the same verdict through InspectResponse, a nil set
// and DefaultBlockSignals.
func TestBlockSignals_DefaultEquivalence(t *testing.T) {
	msgs := []*dns.Msg{
		msgSpec{rcode: dns.RcodeRefused}.build(),
		msgSpec{rcode: dns.RcodeNameError}.build(),
		msgSpec{rcode: dns.RcodeNameError, soa: true}.build(),
		msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0")}}.build(),
		msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{16}}.build(),
		msgSpec{rcode: dns.RcodeServerFailure}.build(),
		msgSpec{answer: []dns.RR{aRR(qn, "192.0.2.1")}}.build(),
	}
	var nilSet *BlockSignals
	for i, m := range msgs {
		a, b, c := InspectResponse(m), nilSet.Inspect(m), DefaultBlockSignals().Inspect(m)
		if a != b || b != c {
			t.Errorf("msg %d: InspectResponse=%+v nil=%+v default=%+v", i, a, b, c)
		}
	}
}

// Signals see the EDE and records after a wire round trip.
func TestBlockSignals_WireRoundTrip(t *testing.T) {
	resp := msgSpec{rcode: dns.RcodeServerFailure, ede: []uint16{18}}.build()
	if err := resp.Pack(); err != nil {
		t.Fatalf("Pack: %v", err)
	}
	msg := new(dns.Msg)
	msg.Data = resp.Data
	if err := msg.Unpack(); err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	if r := mustParse(t, "servfail+ede:18").Inspect(msg); !r.Blocked {
		t.Error("SERVFAIL+EDE 18 should match servfail+ede:18 after a wire round trip")
	}
}

// The canonical names parse back to the same set.
func TestBlockSignals_NamesRoundTrip(t *testing.T) {
	s := mustParse(t, "default", "SERVFAIL+EDE:18", "ip:10.1.2.3/8", "cname:B\u00fccher.Example.", "rcode:notimp", "ede:018")
	again := mustParse(t, s.Names()...)
	if !slices.Equal(s.Names(), again.Names()) {
		t.Errorf("round trip: %v -> %v", s.Names(), again.Names())
	}
}

// FuzzParseBlockSignals checks that parsing never panics, that a parsed set
// inspects any response without panicking, and that canonical names parse
// back to themselves.
func FuzzParseBlockSignals(f *testing.F) {
	for _, seed := range []string{
		"default", "none", "null_ip", "ip:0.0.0.0", "ip:::/0", "ip:146.112.61.104/29",
		"rcode:notimp", "ede:18", "servfail+ede:18", "cname:block.example",
		"refused+nxdomain", "+", "ip:fe80::1%eth0", "cname:..", "cname:b\u00fccher.example",
	} {
		f.Add(seed)
	}
	msgs := []*dns.Msg{
		msgSpec{rcode: dns.RcodeRefused, ede: []uint16{18}}.build(),
		msgSpec{rcode: dns.RcodeNameError}.build(),
		msgSpec{answer: []dns.RR{aRR(qn, "0.0.0.0"), cnameRR(qn, "block.example.")}}.build(),
	}
	f.Fuzz(func(t *testing.T, entry string) {
		s, err := ParseBlockSignals(strings.Split(entry, ","))
		if err != nil {
			return
		}
		for _, m := range msgs {
			if r := s.Inspect(m); r.Blocked && r.ServFail {
				t.Fatalf("%q: a block must not also be a failure", entry)
			}
		}
		again, err := ParseBlockSignals(s.Names())
		if err != nil {
			t.Fatalf("canonical names %q of %q do not parse: %v", s.Names(), entry, err)
		}
		if !slices.Equal(s.Names(), again.Names()) {
			t.Fatalf("round trip %q: %v -> %v", entry, s.Names(), again.Names())
		}
	})
}
