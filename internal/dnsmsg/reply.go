// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"net/netip"

	"codeberg.org/miekg/dns"
	"golang.org/x/net/idna"
)

// NewReply returns a fresh response message for query without modifying
// query. It copies the ID, opcode and Question section; for standard queries
// it also copies the RD, CD and DO bits. All other header bits, the EDNS0
// fields and every RR section start out zero.
//
// codeberg.org/miekg/dns changed dnsutil.SetReply to rewrite its argument in
// place, which would clobber the client's query that callers still use for
// logging, caching and cache-key lookups. This helper keeps the previous
// copy-into-a-new-message behavior.
func NewReply(query *dns.Msg) *dns.Msg {
	resp := &dns.Msg{Question: query.Question}
	resp.ID = query.ID
	resp.Response = true
	resp.Opcode = query.Opcode
	if resp.Opcode == dns.OpcodeQuery {
		resp.RecursionDesired = query.RecursionDesired
		resp.CheckingDisabled = query.CheckingDisabled
		resp.Security = query.Security
	}
	return resp
}

// LowerName case-folds a DNS name for comparison or use as a map key.
//
// DNS name comparison is case-insensitive over ASCII only (RFC 4343 s3):
// exactly the 26 unaccented letters, and no other octet. strings.ToLower is
// Unicode-aware and folds runes such as U+212A KELVIN SIGN to 'k' and U+0130
// to 'i'. The library copies question labels out of the wire verbatim without
// escaping, so an attacker can put those bytes in a QNAME and collide with a
// victim domain's name: "ban\u212a.com" would fold to "bank.com" and overwrite
// the cached entry for a name it does not control. Folding octets rather than
// runes keeps the key faithful to the wire name.
func LowerName(name string) string {
	var b []byte
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			if b == nil {
				b = []byte(name)
			}
			b[i] = c + ('a' - 'A')
		}
	}
	if b == nil {
		return name
	}
	return string(b)
}

// MatchesQuestion reports whether resp answers query: both carry exactly one
// question with the same name (compared case-insensitively over ASCII, RFC
// 4343), type and class. RFC 5452 s9.1 requires a resolver to check this
// before accepting a response; the DNS library only matches the ID. A reply
// with no question section does not match.
func MatchesQuestion(query, resp *dns.Msg) bool {
	if query == nil || resp == nil || len(query.Question) != 1 || len(resp.Question) != 1 {
		return false
	}
	q, r := query.Question[0], resp.Question[0]
	return dns.RRToType(q) == dns.RRToType(r) &&
		q.Header().Class == r.Header().Class &&
		LowerName(q.Header().Name) == LowerName(r.Header().Name)
}

// HasNonASCII reports whether s contains any byte outside the ASCII range,
// which is the only case where IDN conversion can change the name.
func HasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// LookupASCII returns the IDNA lookup form (UTS 46, ACE/Punycode) of a domain
// name and whether the conversion succeeded. It gives the same result as
// idna.Lookup.ToASCII for every input.
//
// Nearly every query name is plain LDH (letters, digits, hyphens) ASCII, and
// for those the conversion only lowercases, so they skip it. The fast path is
// limited to names idna.Lookup is known to accept unchanged apart from case.
// A label that starts or ends with '-', has '-' in both its third and fourth
// positions (reserved for tagged labels such as the "xn--" A-label, which
// must also be valid Punycode), or holds any other character, such as '_' or
// a space, takes the full conversion and its error handling.
func LookupASCII(name string) (string, bool) {
	if isPlainLDH(name) {
		return LowerName(name), true
	}
	ace, err := idna.Lookup.ToASCII(name)
	return ace, err == nil
}

// ToASCII is LookupASCII, returning name unchanged when it does not convert.
func ToASCII(name string) string {
	if ace, ok := LookupASCII(name); ok {
		return ace
	}
	return name
}

// isPlainLDH reports whether every dot-separated label of name consists of
// ASCII letters, digits and inner hyphens only, without the "??--" form.
func isPlainLDH(name string) bool {
	start := 0
	for i := 0; i <= len(name); i++ {
		if i < len(name) && name[i] != '.' {
			c := name[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
			continue
		}
		label := name[start:i]
		if n := len(label); n > 0 {
			if label[0] == '-' || label[n-1] == '-' {
				return false
			}
			if n >= 4 && label[2] == '-' && label[3] == '-' {
				return false
			}
		}
		start = i + 1
	}
	return true
}

// nonPublicRanges are special-purpose ranges (RFC 6890 and successors) that
// netip's IsGlobalUnicast and IsPrivate do not already exclude.
var nonPublicRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}

// IsPublicUnicast reports whether a is a publicly routable unicast address:
// not private, loopback, link-local, multicast, CGNAT, documentation,
// benchmarking or otherwise reserved.
func IsPublicUnicast(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, r := range nonPublicRanges {
		if r.Contains(a) {
			return false
		}
	}
	return true
}
