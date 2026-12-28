// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"codeberg.org/miekg/dns"
)

// SettleTTLs turns the record TTLs of msg, an upstream reply, into the time
// each record may still be cached, in place:
//
//   - an SOA in the authority section, which is there for a negative answer, is
//     lowered to its MINIMUM (RFC 2308 section 5);
//   - age, the seconds an HTTP cache has held the reply, is taken off every
//     record, down to 0 (RFC 8484 section 5.1).
//
// OPT is skipped: RFC 6891 section 6.1.3 reuses its TTL field.
func SettleTTLs(msg *dns.Msg, age uint32) {
	for _, rr := range msg.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			soa.Hdr.TTL = min(soa.Hdr.TTL, soa.Minttl)
		}
	}
	if age == 0 {
		return
	}
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if _, ok := rr.(*dns.OPT); !ok {
				h := rr.Header()
				h.TTL -= min(h.TTL, age)
			}
		}
	}
}

// ClientTTLPolicy is how the record TTLs of an answer are shaped before it is
// sent to a client.
type ClientTTLPolicy struct {
	// Floor is the minimum TTL of every record (cache.client_min_ttl). 0
	// passes the upstream TTLs through.
	Floor uint32
	// NegMin is the minimum negative-caching time (cache.negative_min_ttl).
	// An SOA in the authority section has its TTL raised to it: RFC 2308
	// caches a negative answer for the lesser of that TTL and MINIMUM.
	NegMin uint32
	// RaiseMinimum also raises that SOA's MINIMUM field to NegMin. MINIMUM is
	// covered by the SOA's RRSIG, so callers set it only for clients that did
	// not ask for DNSSEC records.
	RaiseMinimum bool
}

// ApplyClientTTLs shapes the record TTLs of msg in place. Every record (OPT
// excluded: RFC 6891 section 6.1.3 reuses its TTL field) gets at least
// p.Floor; each SOA in the authority section gets at least p.NegMin as its
// TTL and, with p.RaiseMinimum, as its MINIMUM. An SOA in the answer section
// is data the client asked for and only gets the floor.
//
// It never lowers a TTL; a cache hit is capped beforehand
// (cache.MakeCachedResponse). Blocked replies are not shaped.
func ApplyClientTTLs(msg *dns.Msg, p ClientTTLPolicy) {
	if msg == nil {
		return
	}
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra} {
		for _, rr := range section {
			raiseTTL(rr, p.Floor)
		}
	}
	for _, rr := range msg.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			raiseTTL(rr, p.Floor)
			continue
		}
		raiseTTL(rr, max(p.Floor, p.NegMin))
		if p.RaiseMinimum && soa.Minttl < p.NegMin {
			soa.Minttl = p.NegMin
		}
	}
}

// CapTTLs lowers every record TTL of msg above limit to it, in place. OPT is
// skipped: RFC 6891 section 6.1.3 reuses its TTL field.
func CapTTLs(msg *dns.Msg, limit uint32) {
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			if _, ok := rr.(*dns.OPT); !ok {
				h := rr.Header()
				h.TTL = min(h.TTL, limit)
			}
		}
	}
}

// raiseTTL sets rr's TTL to min when it is lower.
func raiseTTL(rr dns.RR, min uint32) {
	if rr == nil {
		return
	}
	if _, ok := rr.(*dns.OPT); ok {
		return
	}
	if h := rr.Header(); h.TTL < min {
		h.TTL = min
	}
}

// LowestTTL returns the lowest TTL of the answer and authority sections, the
// records an HTTP cache's freshness lifetime is bounded by (RFC 8484 section
// 5.1), and false when there are none.
func LowestTTL(msg *dns.Msg) (uint32, bool) {
	if msg == nil {
		return 0, false
	}
	var lowest uint32
	found := false
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns} {
		for _, rr := range section {
			if rr == nil {
				continue
			}
			if ttl := rr.Header().TTL; !found || ttl < lowest {
				lowest, found = ttl, true
			}
		}
	}
	return lowest, found
}
