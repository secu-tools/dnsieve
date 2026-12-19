// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package localzone

import (
	"strconv"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func query(name string, qtype uint16) *dns.Msg {
	q := dnsutil.SetQuestion(new(dns.Msg), name, qtype)
	q.ID = 4242
	q.RecursionDesired = true
	return q
}

// The built-in zones are exactly the IANA Locally-Served DNS Zones registry
// (IPv4, IPv6 and transport-independent parts) plus the special-use names
// whose RFC tells caching servers to answer them locally.
func TestZonesMatchRegistries(t *testing.T) {
	want := map[string]string{}
	add := func(z, rfc string) { want[z] = rfc }
	add("10.in-addr.arpa.", "RFC 6303")
	for i := 16; i <= 31; i++ {
		add(strconv.Itoa(i)+".172.in-addr.arpa.", "RFC 6303")
	}
	add("168.192.in-addr.arpa.", "RFC 6303")
	for _, z := range []string{"0", "127", "254.169", "2.0.192", "100.51.198", "113.0.203", "255.255.255.255"} {
		add(z+".in-addr.arpa.", "RFC 6303")
	}
	for i := 64; i <= 127; i++ {
		add(strconv.Itoa(i)+".100.in-addr.arpa.", "RFC 7793")
	}
	add("0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", "RFC 6303")
	add("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", "RFC 6303")
	for _, z := range []string{"d.f", "8.e.f", "9.e.f", "a.e.f", "b.e.f", "8.b.d.0.1.0.0.2"} {
		add(z+".ip6.arpa.", "RFC 6303")
	}
	add("home.arpa.", "RFC 8375")
	add("resolver.arpa.", "RFC 9462")
	add("service.arpa.", "RFC 9665")
	add("localhost.", "RFC 6761")
	add("invalid.", "RFC 6761")
	add("test.", "RFC 6761")
	add("local.", "RFC 6762")
	add("onion.", "RFC 7686")

	got := zoneList()
	if len(got) != len(want) || len(want) != 89+8+3+5 {
		t.Fatalf("%d zones, want %d (89 IPv4 + 8 IPv6 + 3 transport-independent + 5 special-use)", len(got), len(want))
	}
	for _, z := range got {
		if rfc, ok := want[z.Name]; !ok {
			t.Errorf("unexpected zone %s", z.Name)
		} else if rfc != z.RFC {
			t.Errorf("%s: RFC %q, want %q", z.Name, z.RFC, rfc)
		}
	}
}

// Names next to a locally served zone, and special-use names the RFCs say
// caching servers must resolve normally, are not local.
func TestNotLocal(t *testing.T) {
	s := New(nil)
	for _, name := range []string{
		"example.com.", "www.example.org.", "example.", // RFC 6761 s6.5: resolve normally
		"foo.alt.",                                    // RFC 9476 s3.2: not special
		"ipv4only.arpa.", "170.0.0.192.in-addr.arpa.", // RFC 8880 s7: not special
		"8.8.8.8.in-addr.arpa.",
		"1.15.172.in-addr.arpa.", "1.32.172.in-addr.arpa.", // just outside 172.16/12
		"1.63.100.in-addr.arpa.", "1.128.100.in-addr.arpa.", // just outside 100.64/10
		"1.1.169.in-addr.arpa.",            // not 169.254
		"c.e.f.ip6.arpa.", "c.f.ip6.arpa.", // RFC 6303 s5: out of scope
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", // shorter than ::
		"localhost.example.com.", "mylocal.", "notonion.", "arpa.", "in-addr.arpa.", ".",
	} {
		if z, ok := s.Match(name); ok {
			t.Errorf("%s matched zone %s", name, z.Name)
		}
		if r := s.Answer(query(name, dns.TypeA)); r != nil {
			t.Errorf("%s answered locally", name)
		}
	}
}

// The closest enclosing zone matches, whatever the case of the name
// (RFC 4343).
func TestMatch(t *testing.T) {
	s := New(nil)
	for name, zone := range map[string]string{
		"1.0.168.192.IN-ADDR.ARPA.": "168.192.in-addr.arpa.",
		"4.3.2.10.in-addr.arpa.":    "10.in-addr.arpa.",
		"5.5.70.100.in-addr.arpa.":  "70.100.in-addr.arpa.",
		"1.0.0.127.in-addr.arpa.":   "127.in-addr.arpa.",
		"x.y.HOME.arpa.":            "home.arpa.",
		"_dns.resolver.arpa.":       "resolver.arpa.",
		"printer.Local.":            "local.",
		"a.b.localhost.":            "localhost.",
		"duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion.": "onion.",
		strings.Repeat("0.", 32) + "ip6.arpa.":                            strings.Repeat("0.", 32) + "ip6.arpa.",
		"1.2.3.4.d.f.ip6.arpa.":                                           "d.f.ip6.arpa.",
	} {
		z, ok := s.Match(name)
		if !ok || z.Name != zone {
			t.Errorf("Match(%s) = %q, %v; want %q", name, z.Name, ok, zone)
		}
	}
}

// RFC 6303 section 3: the behaviour can be disabled per zone. Exclusions
// are matched in any case, with or without the trailing dot, and only the
// zone named is excluded.
func TestExclude(t *testing.T) {
	s := New([]string{"HOME.ARPA", " 168.192.in-addr.arpa. ", "not-a-zone"})
	for _, name := range []string{"x.home.arpa.", "1.1.168.192.in-addr.arpa."} {
		if s.Answer(query(name, dns.TypeA)) != nil {
			t.Errorf("%s answered locally though its zone is excluded", name)
		}
	}
	if s.Answer(query("1.1.1.10.in-addr.arpa.", dns.TypePTR)) == nil {
		t.Error("10.in-addr.arpa is not excluded and must still be answered")
	}
	if !Known("Home.Arpa") || Known("not-a-zone") || Known("arpa") {
		t.Error("Known is wrong")
	}
	var none *Set
	if none.Answer(query("localhost.", dns.TypeA)) != nil {
		t.Error("a nil Set answers nothing")
	}
}

// Every local answer is an authoritative reply to the client's query: its
// ID, question and RD echoed, AA=1, RA=1 and AD=0.
func checkHeader(t *testing.T, q, r *dns.Msg) {
	t.Helper()
	if r.ID != q.ID || !r.Response || !r.Authoritative || !r.RecursionAvailable || r.Security || !r.RecursionDesired {
		t.Errorf("header: id=%d qr=%v aa=%v ra=%v ad=%v rd=%v", r.ID, r.Response, r.Authoritative, r.RecursionAvailable, r.Security, r.RecursionDesired)
	}
	if len(r.Question) != 1 || r.Question[0].Header().Name != q.Question[0].Header().Name {
		t.Errorf("question not echoed: %v", r.Question)
	}
}

// checkSOA checks r's authority section is exactly zone's RFC 6303 SOA.
func checkSOA(t *testing.T, rrs []dns.RR, zone string) {
	t.Helper()
	if len(rrs) != 1 {
		t.Fatalf("want one SOA, got %v", rrs)
	}
	s, ok := rrs[0].(*dns.SOA)
	if !ok {
		t.Fatalf("want SOA, got %T", rrs[0])
	}
	if s.Hdr.Name != zone || s.Hdr.TTL != TTL || s.Ns != zone || s.Mbox != "nobody.invalid." ||
		s.Serial != 1 || s.Refresh != 3600 || s.Retry != 1200 || s.Expire != 604800 || s.Minttl != TTL {
		t.Errorf("SOA %v is not RFC 6303's for %s", s, zone)
	}
}

// RFC 6303 section 3: NXDOMAIN below the apex of an empty zone; SOA, NS
// and NODATA at the apex. The DS record at the apex lives in the parent zone
// and is resolved normally (RFC 8375 s4, RFC 9665 s8.4).
func TestEmptyZone(t *testing.T) {
	s := New(nil)

	q := query("1.1.168.192.in-addr.arpa.", dns.TypePTR)
	r := s.Answer(q)
	checkHeader(t, q, r)
	if r.Rcode != dns.RcodeNameError || len(r.Answer) != 0 {
		t.Errorf("below apex: rcode %s, %d answers; want NXDOMAIN", dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	checkSOA(t, r.Ns, "168.192.in-addr.arpa.")

	r = s.Answer(query("home.arpa.", dns.TypeSOA))
	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("apex SOA rcode %s", dns.RcodeToString[r.Rcode])
	}
	checkSOA(t, r.Answer, "home.arpa.")

	r = s.Answer(query("home.arpa.", dns.TypeNS))
	if len(r.Answer) != 1 || r.Answer[0].(*dns.NS).Ns != "home.arpa." || r.Answer[0].Header().TTL != TTL {
		t.Errorf("apex NS answer %v", r.Answer)
	}

	r = s.Answer(query("home.arpa.", dns.TypeA))
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Errorf("apex A: want NODATA, got %s with %d answers", dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	checkSOA(t, r.Ns, "home.arpa.")

	for _, apex := range []string{"home.arpa.", "service.arpa.", "resolver.arpa.", "10.in-addr.arpa."} {
		if s.Answer(query(apex, dns.TypeDS)) != nil {
			t.Errorf("DS at the %s apex must be resolved normally", apex)
		}
	}
	// Below the apex the empty zone is authoritative for DS too.
	if r := s.Answer(query("x.home.arpa.", dns.TypeDS)); r == nil || r.Rcode != dns.RcodeNameError {
		t.Error("DS below the apex: want NXDOMAIN")
	}
}

// RFC 9462 section 6.4: NODATA for any type at _dns.resolver.arpa (DDR
// answers SVCB before this) and any name under resolver.arpa.
func TestResolverArpa(t *testing.T) {
	s := New(nil)
	for _, q := range []*dns.Msg{
		query("_dns.resolver.arpa.", dns.TypeA),
		query("_dns.resolver.arpa.", dns.TypeSVCB),
		query("anything.resolver.arpa.", dns.TypeAAAA),
		query("resolver.arpa.", dns.TypeA),
	} {
		r := s.Answer(q)
		checkHeader(t, q, r)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Errorf("%s: want NODATA, got %s with %d answers", q.Question[0].Header().Name, dns.RcodeToString[r.Rcode], len(r.Answer))
		}
		checkSOA(t, r.Ns, "resolver.arpa.")
	}
}

// RFC 6761 s6.4 (invalid), s6.2 (test), RFC 6762 s22.1 (local) and RFC 7686
// s2 (onion): NXDOMAIN for every query, the TLD itself included.
func TestNXDomainNames(t *testing.T) {
	s := New(nil)
	for name, zone := range map[string]string{
		"invalid.": "invalid.", "foo.invalid.": "invalid.",
		"test.": "test.", "a.b.test.": "test.",
		"local.": "local.", "printer.local.": "local.",
		"onion.": "onion.", "example.onion.": "onion.",
	} {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeSOA, dns.TypeNS, dns.TypeTXT, dns.TypeDS} {
			q := query(name, qtype)
			r := s.Answer(q)
			checkHeader(t, q, r)
			if r.Rcode != dns.RcodeNameError || len(r.Answer) != 0 {
				t.Errorf("%s %s: want NXDOMAIN, got %s", name, dns.TypeToString[qtype], dns.RcodeToString[r.Rcode])
			}
			checkSOA(t, r.Ns, zone)
		}
	}
}

// RFC 6761 s6.3: localhost and every name under it give the loopback
// address to address queries and a negative answer to every other type.
func TestLocalhost(t *testing.T) {
	s := New(nil)
	for _, name := range []string{"localhost.", "LocalHost.", "app.localhost."} {
		q := query(name, dns.TypeA)
		r := s.Answer(q)
		checkHeader(t, q, r)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.A).Addr.String() != "127.0.0.1" || r.Answer[0].Header().Name != name {
			t.Errorf("%s A: %v", name, r.Answer)
		}
		r = s.Answer(query(name, dns.TypeAAAA))
		if len(r.Answer) != 1 || r.Answer[0].(*dns.AAAA).Addr.String() != "::1" {
			t.Errorf("%s AAAA: %v", name, r.Answer)
		}
		r = s.Answer(query(name, dns.TypeMX))
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Errorf("%s MX: want NODATA, got %s with %d answers", name, dns.RcodeToString[r.Rcode], len(r.Answer))
		}
		checkSOA(t, r.Ns, "localhost.")
	}
	if r := s.Answer(query("localhost.", dns.TypeANY)); len(r.Answer) != 2 {
		t.Errorf("localhost ANY: want both loopback addresses, got %v", r.Answer)
	}
}

// Only class IN is served locally; other classes (CHAOS queries for
// version.bind and the like) take the normal path.
func TestOnlyClassIN(t *testing.T) {
	q := query("localhost.", dns.TypeTXT)
	q.Question[0].Header().Class = dns.ClassCHAOS
	if New(nil).Answer(q) != nil {
		t.Error("a CHAOS query was answered locally")
	}
}

// A local answer must pack: it is sent to the client as is.
func TestAnswersPack(t *testing.T) {
	s := New(nil)
	for _, z := range zoneList() {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeSOA, dns.TypeNS, dns.TypePTR, dns.TypeANY} {
			for _, name := range []string{z.Name, "x." + z.Name} {
				r := s.Answer(query(name, qtype))
				if r == nil {
					t.Fatalf("%s %s not answered", name, dns.TypeToString[qtype])
				}
				if err := r.Pack(); err != nil {
					t.Errorf("%s %s: pack: %v", name, dns.TypeToString[qtype], err)
				}
			}
		}
	}
}

// tlds holds exactly the top-level labels of the built-in zones, so the
// fast check in Match never skips a local name.
func TestTLDsCoverEveryZone(t *testing.T) {
	want := map[string]bool{}
	for _, z := range zoneList() {
		labels := strings.Split(strings.TrimSuffix(z.Name, "."), ".")
		want[labels[len(labels)-1]] = true
	}
	if len(want) != len(tlds) {
		t.Fatalf("zones use top-level labels %v, tlds is %v", want, tlds)
	}
	for _, tld := range tlds {
		if !want[tld] {
			t.Errorf("tlds has %q, which no zone uses", tld)
		}
	}
	for name, want := range map[string]bool{
		"LOCALHOST.": true, "x.Home.ARPA.": true, "a.b.c.Test.": true,
		"example.com.": false, "com.": false, ".": false, "arpa.": false,
	} {
		if _, ok := New(nil).Match(name); ok != want {
			t.Errorf("Match(%q) = %v, want %v", name, ok, want)
		}
	}
}
