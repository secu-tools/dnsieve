// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package localzone answers queries for special-use and locally served
// names without asking any upstream, as the RFCs that reserve them direct
// caching DNS servers to:
//
//   - RFC 6303 (and the IANA Locally-Served DNS Zones registry, which adds
//     RFC 7793, RFC 8375, RFC 9462 and RFC 9665): reverse zones of private,
//     loopback, link-local and documentation addresses, home.arpa,
//     service.arpa and resolver.arpa are served as empty zones;
//   - RFC 6761: localhost answers with the loopback address, invalid and
//     test with NXDOMAIN (example names are resolved normally);
//   - RFC 6762: local (mDNS) answers with NXDOMAIN;
//   - RFC 7686: onion answers with NXDOMAIN.
//
// Names the RFCs say caching servers should not treat as special (alt,
// RFC 9476; ipv4only.arpa and its reverse names, RFC 8880; example names,
// RFC 6761) are not here, and are resolved normally.
//
// Every zone can be excluded, so that it is resolved normally: RFC 6303
// section 3 requires a way to disable the behaviour per zone, RFC 6761
// section 6.2 asks for one for test, and RFC 8375 section 4 for home.arpa.
package localzone

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// kind is how a zone answers.
type kind int

const (
	// empty is an RFC 6303 locally served empty zone: NXDOMAIN below the
	// apex; SOA, NS or NODATA at the apex.
	empty kind = iota
	// nodata is resolver.arpa (RFC 9462 section 6.4): NODATA for every name,
	// with the apex's SOA and NS as in an empty zone.
	nodata
	// nxdomain is a special-use name every query for which gets NXDOMAIN
	// (invalid and test, RFC 6761; local, RFC 6762; onion, RFC 7686).
	nxdomain
	// loopback is localhost (RFC 6761 section 6.3): the loopback address for
	// address queries, NODATA for every other type.
	loopback
)

// TTL is the TTL of every record in a local answer, and the negative
// caching time of its SOA: RFC 6303 section 3's example values, which give
// a negative cache TTL of three hours.
const TTL = 10800

// Zone is one locally served zone.
type Zone struct {
	// Name is the zone apex, lower case, with the trailing dot.
	Name string
	// RFC is the document that makes the zone locally served.
	RFC  string
	kind kind
}

// zones is every built-in zone, keyed by Name.
var zones = buildZones()

// tlds are the top-level labels of the built-in zones. A name under none
// of them, which is nearly every query, is not looked up at all.
var tlds = []string{"arpa", "localhost", "invalid", "test", "local", "onion"}

func buildZones() map[string]Zone {
	m := map[string]Zone{}
	add := func(name, rfc string, k kind) {
		m[name] = Zone{Name: name, RFC: rfc, kind: k}
	}

	// IANA IPv4 Locally-Served DNS Zone registry.
	add("10.in-addr.arpa.", "RFC 6303", empty)
	for i := 16; i <= 31; i++ {
		add(strconv.Itoa(i)+".172.in-addr.arpa.", "RFC 6303", empty)
	}
	add("168.192.in-addr.arpa.", "RFC 6303", empty)
	for _, z := range []string{
		"0.in-addr.arpa.",               // "this" network
		"127.in-addr.arpa.",             // loopback
		"254.169.in-addr.arpa.",         // link local
		"2.0.192.in-addr.arpa.",         // TEST-NET-1
		"100.51.198.in-addr.arpa.",      // TEST-NET-2
		"113.0.203.in-addr.arpa.",       // TEST-NET-3
		"255.255.255.255.in-addr.arpa.", // broadcast
	} {
		add(z, "RFC 6303", empty)
	}
	for i := 64; i <= 127; i++ { // 100.64.0.0/10, shared address space
		add(strconv.Itoa(i)+".100.in-addr.arpa.", "RFC 7793", empty)
	}

	// IANA IPv6 Locally-Served DNS Zone registry.
	zeros := strings.Repeat("0.", 31)
	add("0."+zeros+"ip6.arpa.", "RFC 6303", empty) // ::
	add("1."+zeros+"ip6.arpa.", "RFC 6303", empty) // ::1
	add("d.f.ip6.arpa.", "RFC 6303", empty)        // fd00::/8, unique local
	for _, z := range []string{"8", "9", "a", "b"} {
		add(z+".e.f.ip6.arpa.", "RFC 6303", empty) // fe80::/10, link local
	}
	add("8.b.d.0.1.0.0.2.ip6.arpa.", "RFC 6303", empty) // 2001:db8::/32

	// IANA Transport-Independent Locally-Served DNS Zone registry.
	add("home.arpa.", "RFC 8375", empty)
	add("resolver.arpa.", "RFC 9462", nodata)
	add("service.arpa.", "RFC 9665", empty)

	// Special-use domain names.
	add("localhost.", "RFC 6761", loopback)
	add("invalid.", "RFC 6761", nxdomain)
	add("test.", "RFC 6761", nxdomain)
	add("local.", "RFC 6762", nxdomain)
	add("onion.", "RFC 7686", nxdomain)
	return m
}

// canonical returns name as a zone name: lower case, with the trailing
// dot, and surrounding spaces trimmed.
func canonical(name string) string {
	return dnsutil.Fqdn(dnsmsg.LowerName(strings.TrimSpace(name)))
}

// Known reports whether name (in any case, with or without the trailing
// dot) is a built-in zone.
func Known(name string) bool {
	_, ok := zones[canonical(name)]
	return ok
}

// underTLD reports whether name's top-level label is one of tlds, in any
// case, without allocating.
func underTLD(name string) bool {
	name = strings.TrimSuffix(name, ".")
	tld := name[strings.LastIndexByte(name, '.')+1:]
	for _, t := range tlds {
		if strings.EqualFold(tld, t) {
			return true
		}
	}
	return false
}

// zoneList returns every built-in zone, sorted by name.
func zoneList() []Zone {
	out := make([]Zone, 0, len(zones))
	for _, z := range zones {
		out = append(out, z)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Set is the zones a server answers locally: every built-in zone but the
// excluded ones. A nil *Set answers nothing.
type Set struct {
	zones map[string]Zone
}

// New returns the built-in zones without those in exclude (zone names in
// any case, with or without the trailing dot). Names that are not built-in
// zones are ignored.
func New(exclude []string) *Set {
	skip := map[string]bool{}
	for _, e := range exclude {
		skip[canonical(e)] = true
	}
	s := &Set{zones: make(map[string]Zone, len(zones))}
	for name, z := range zones {
		if !skip[name] {
			s.zones[name] = z
		}
	}
	return s
}

// Match returns the zone that name falls in, the closest enclosing one,
// and whether there is one.
func (s *Set) Match(name string) (Zone, bool) {
	if s == nil || !underTLD(name) {
		return Zone{}, false
	}
	return s.match(dnsmsg.LowerName(name))
}

// match is Match for a name already in lower case.
func (s *Set) match(name string) (Zone, bool) {
	for {
		if z, ok := s.zones[name]; ok {
			return z, true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 || i == len(name)-1 {
			return Zone{}, false
		}
		name = name[i+1:]
	}
}

// Answer returns the local answer to query, or nil when query is to be
// resolved normally: its name is in no zone of s, its class is not IN, or
// it asks for the DS record at a zone apex, which lives in the parent zone
// and must be answered from there (RFC 8375 section 4, RFC 9665 section
// 8.4).
//
// The answer is authoritative (AA=1, RFC 6303 section 3), offers recursion
// (RA=1) and is never marked authenticated (AD=0): it is local data, not
// validated DNSSEC data. Negative answers carry the zone's SOA in the
// authority section, so clients cache them for TTL seconds (RFC 2308).
func (s *Set) Answer(query *dns.Msg) *dns.Msg {
	if s == nil || len(query.Question) != 1 {
		return nil
	}
	q := query.Question[0]
	if q.Header().Class != dns.ClassINET || !underTLD(q.Header().Name) {
		return nil
	}
	name := dnsmsg.LowerName(q.Header().Name)
	z, ok := s.match(name)
	if !ok {
		return nil
	}
	qtype := dns.RRToType(q)
	apex := name == z.Name
	if apex && qtype == dns.TypeDS && (z.kind == empty || z.kind == nodata) {
		return nil
	}

	resp := dnsmsg.NewReply(query)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	resp.Security = false
	owner := q.Header().Name // the client's spelling (RFC 4343)

	switch z.kind {
	case nxdomain:
		return negative(resp, z, dns.RcodeNameError)
	case loopback:
		if answerLoopback(resp, owner, qtype) {
			return resp
		}
	case empty:
		if !apex {
			return negative(resp, z, dns.RcodeNameError)
		}
	}
	// The apex of an empty, nodata or loopback zone, or any name in a nodata
	// zone, or a localhost name asked for a type other than an address.
	if apex {
		switch qtype {
		case dns.TypeSOA, dns.TypeANY:
			// RFC 8482 lets ANY be answered with one RRset.
			resp.Answer = append(resp.Answer, soa(z.Name))
			return resp
		case dns.TypeNS:
			resp.Answer = append(resp.Answer, &dns.NS{
				Hdr: dns.Header{Name: z.Name, Class: dns.ClassINET, TTL: TTL},
				NS:  rdata.NS{Ns: z.Name},
			})
			return resp
		}
	}
	return negative(resp, z, dns.RcodeSuccess)
}

// answerLoopback adds the loopback address records for a localhost name
// (RFC 6761 section 6.3), and reports whether qtype is an address query.
// An ANY query gets both addresses (RFC 8482 allows any subset).
func answerLoopback(resp *dns.Msg, owner string, qtype uint16) bool {
	hdr := dns.Header{Name: owner, Class: dns.ClassINET, TTL: TTL}
	v4 := &dns.A{Hdr: hdr, A: rdata.A{Addr: netip.AddrFrom4([4]byte{127, 0, 0, 1})}}
	v6 := &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: netip.IPv6Loopback()}}
	switch qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, v4)
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, v6)
	case dns.TypeANY:
		resp.Answer = append(resp.Answer, v4, v6)
	default:
		return false
	}
	return true
}

// negative makes resp a negative answer (NXDOMAIN, or NODATA with
// rcode NOERROR) carrying z's SOA in the authority section.
func negative(resp *dns.Msg, z Zone, rcode uint16) *dns.Msg {
	resp.Rcode = rcode
	resp.Ns = append(resp.Ns, soa(z.Name))
	return resp
}

// soa is the SOA record of a locally served zone, with RFC 6303 section 3's
// values: MNAME the zone name, RNAME nobody.invalid., serial 1, and the
// example timers, whose MINIMUM gives a three hour negative cache TTL.
func soa(zone string) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.Header{Name: zone, Class: dns.ClassINET, TTL: TTL},
		SOA: rdata.SOA{
			Ns:      zone,
			Mbox:    "nobody.invalid.",
			Serial:  1,
			Refresh: 3600,
			Retry:   1200,
			Expire:  604800,
			Minttl:  TTL,
		},
	}
}
