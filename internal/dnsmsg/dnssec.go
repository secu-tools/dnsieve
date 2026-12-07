// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"codeberg.org/miekg/dns"
)

// isDNSSECAuthType reports whether t is a DNSSEC authentication record type
// that a client which did not ask for DNSSEC records is not sent: RRSIG,
// NSEC, DNSKEY and NSEC3 (RFC 4035 s3.1.4.1, RFC 3225 s3). DS is not one of
// them: it is ordinary data of the parent zone.
func isDNSSECAuthType(t uint16) bool {
	switch t {
	case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY, dns.TypeNSEC3:
		return true
	}
	return false
}

// StripDNSSEC removes DNSSEC records from msg for a client whose query did
// not set DO (RFC 3225 s3). The Answer section keeps records of qtype, so a
// query for RRSIG or DNSKEY still gets its answer.
//
// The sections are replaced, never filtered in place: msg may share its
// slices with a cache entry.
func StripDNSSEC(msg *dns.Msg, qtype uint16) {
	if msg == nil {
		return
	}
	msg.Answer = dropRRs(msg.Answer, func(t uint16) bool { return t != qtype && isDNSSECAuthType(t) })
	msg.Ns = dropRRs(msg.Ns, isDNSSECAuthType)
	msg.Extra = dropRRs(msg.Extra, isDNSSECAuthType)
}

// dropRRs returns rrs without the records whose type drop reports true, as a
// new slice; rrs itself when nothing is dropped.
func dropRRs(rrs []dns.RR, drop func(uint16) bool) []dns.RR {
	n := 0
	for _, rr := range rrs {
		if rr != nil && drop(dns.RRToType(rr)) {
			n++
		}
	}
	if n == 0 {
		return rrs
	}
	out := make([]dns.RR, 0, len(rrs)-n)
	for _, rr := range rrs {
		if rr == nil || !drop(dns.RRToType(rr)) {
			out = append(out, rr)
		}
	}
	return out
}
