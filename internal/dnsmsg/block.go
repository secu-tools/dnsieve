// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
// Package dnsmsg provides DNS response inspection and block-signal
// detection for multiple upstream provider conventions.
package dnsmsg

import (
	"net/netip"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

// blockedUDPSize is the EDNS0 UDP payload size advertised in blocked
// responses. It matches the proxy's default (RFC 9715) and ensures the
// OPT record -- which carries the EDE option -- is always included in the
// wire format even before PrepareClientResponse assigns the final value.
const blockedUDPSize uint16 = 1232

// Blocking mode constants. These correspond to the blocking.mode config value.
const (
	// BlockingModeNull returns NOERROR with 0.0.0.0 for A queries and ::
	// for AAAA queries. Other query types receive NODATA (NOERROR with
	// empty answer). Both Pi-hole and Technitium recommend this mode.
	// Connections to blocked domains fail immediately without timeout.
	BlockingModeNull = "null"

	// BlockingModeNXDomain returns NXDOMAIN with empty answer section.
	// Signals the domain does not exist. Some clients retry more
	// aggressively than with null mode.
	BlockingModeNXDomain = "nxdomain"

	// BlockingModeNODATA returns NOERROR with empty answer section.
	// Signals the domain exists but has no records of the requested type.
	// Better client acceptance than NXDOMAIN in some environments.
	BlockingModeNODATA = "nodata"

	// BlockingModeRefused returns REFUSED with empty answer section.
	// Caution: some clients may fall back to another DNS resolver.
	BlockingModeRefused = "refused"
)

// DefaultBlockedTTL is the default TTL of a blocked reply as the client sees
// it (cache.client_blocked_ttl), for its records and synthesized SOA.
const DefaultBlockedTTL uint32 = 86400

// makeSynthesizedSOA builds a minimal SOA record for inclusion in the
// Authority section of synthesized NXDOMAIN/NODATA blocked responses.
// Per RFC 2308 Section 5, the MINIMUM field of the SOA controls how long
// downstream resolvers cache the negative answer.
//
// The SOA uses a static synthetic zone identity because the proxy acts as
// an authoritative blocking resolver and does not know the real upstream
// zone. Downstream caches that honour the SOA MINIMUM will cache the
// negative answer for ttl seconds.
func makeSynthesizedSOA(ownerName string, ttl uint32) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.Header{
			Name:  ownerName,
			Class: dns.ClassINET,
			TTL:   ttl,
		},
		SOA: rdata.SOA{
			Ns:      "ns.dnsieve.invalid.",
			Mbox:    "hostmaster.dnsieve.invalid.",
			Serial:  1,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minttl:  ttl,
		},
	}
}

// InspectResult holds the outcome of inspecting a DNS response.
type InspectResult struct {
	Blocked bool // A configured block signal matched
	// BlockSignal is the canonical text of the signal that matched, e.g.
	// "nxdomain_no_soa" or "servfail+ede:18". Empty unless Blocked.
	BlockSignal string
	// ServFail marks a server-side failure: the reply says nothing about the
	// name, so it is never selected as an answer or cached. SERVFAIL is one;
	// see BlockSignals.Inspect for the full set.
	ServFail  bool
	NXDomain  bool // NXDOMAIN rcode (may or may not be block)
	HasDNSSEC bool // Response contains DNSSEC data (RRSIG in Answer/Authority, or AD=1)
	Rcode     int  // Raw DNS rcode
}

// InspectResponse inspects msg with the default block signals
// (DefaultBlockSignalNames). See BlockSignals.Inspect.
func InspectResponse(msg *dns.Msg) InspectResult {
	return DefaultBlockSignals().Inspect(msg)
}

// Inspect examines a parsed DNS message from the upstream these signals
// belong to and classifies it as a block, an answer or a server failure.
//
// Checked in this order:
//  1. Server failure: a nil message, TC=1, or an opcode other than QUERY.
//  2. Block: the first configured signal that matches, whatever the rcode.
//  3. Answer: NOERROR or NXDOMAIN.
//  4. Server failure: any other rcode. It says nothing about the name, so it
//     is never selected as an answer or cached.
func (s *BlockSignals) Inspect(msg *dns.Msg) InspectResult {
	if msg == nil {
		return InspectResult{ServFail: true, Rcode: dns.RcodeServerFailure}
	}

	result := InspectResult{Rcode: int(msg.Rcode)}
	if msg.Truncated || msg.Opcode != dns.OpcodeQuery {
		result.ServFail = true
		return result
	}

	result.BlockSignal = s.match(msg)
	result.Blocked = result.BlockSignal != ""
	if !result.Blocked && msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError {
		result.ServFail = true
		return result
	}

	// Detect DNSSEC: AD=1 means upstream validated the chain;
	// RRSIG records mean the upstream provided signed data.
	result.HasDNSSEC = HasDNSSECData(msg)
	result.NXDomain = msg.Rcode == dns.RcodeNameError
	return result
}

// HasDNSSECData returns true if the response carries DNSSEC data: either the
// AD (Authenticated Data) bit is set (upstream has validated the chain), or
// RRSIG records are present in the Answer or Authority section (upstream
// returned signed data for a validating client to verify). The cache uses it
// to mark entries that hold DNSSEC data.
func HasDNSSECData(msg *dns.Msg) bool {
	if msg.AuthenticatedData {
		return true
	}
	for _, rr := range msg.Answer {
		if _, ok := rr.(*dns.RRSIG); ok {
			return true
		}
	}
	for _, rr := range msg.Ns {
		if _, ok := rr.(*dns.RRSIG); ok {
			return true
		}
	}
	return false
}

// MakeBlockedResponse creates a DNS response that signals a blocked domain
// to the client using the specified blocking mode (see the BlockingMode*
// constants). All modes include Extended DNS Error (EDE) code 15 (Blocked)
// per RFC 8914 section 4.16, with extra text naming the upstream that
// detected the block.
//
// The blockedBy parameter identifies the upstream that signalled the block
// (e.g., "dns.quad9.net"). It is sent to the client: pass the upstream's
// client-facing name (upstream.FanOutResult.BlockedByName). Pass empty string
// for cached blocked responses.
//
// ttl is the TTL of the synthesized records and the TTL and MINIMUM of the
// synthesized SOA (cache.client_blocked_ttl; see DefaultBlockedTTL).
func MakeBlockedResponse(query *dns.Msg, mode string, blockedBy string, ttl uint32) *dns.Msg {
	resp := NewReply(query)
	resp.Authoritative = false
	resp.RecursionAvailable = true

	// Ensure the OPT record is emitted during Pack even if PrepareClientResponse
	// has not yet run. The EDE option is carried inside the OPT record.
	resp.UDPSize = blockedUDPSize

	// Build EDE extra text with upstream identification.
	edeText := "Blocked"
	if blockedBy != "" {
		edeText = "Blocked (" + blockedBy + ")"
	}

	// RFC 8914 EDE code 15 (Blocked): informs the client that the upstream
	// filter deliberately blocked this domain.
	resp.Pseudo = append(resp.Pseudo, &dns.EDE{
		InfoCode:  dns.ExtendedErrorBlocked,
		ExtraText: edeText,
	})

	switch mode {
	case BlockingModeNXDomain:
		resp.Rcode = dns.RcodeNameError
		// RFC 2308: include a synthesized SOA in the Authority section so
		// that downstream resolvers cache the negative answer correctly and
		// interpret the MINIMUM field as the negative TTL.
		if len(query.Question) > 0 {
			resp.Ns = append(resp.Ns, makeSynthesizedSOA(query.Question[0].Header().Name, ttl))
		}

	case BlockingModeNODATA:
		resp.Rcode = dns.RcodeSuccess
		// RFC 2308: include a synthesized SOA in the Authority section for
		// NODATA responses so downstream caches observe the negative TTL.
		if len(query.Question) > 0 {
			resp.Ns = append(resp.Ns, makeSynthesizedSOA(query.Question[0].Header().Name, ttl))
		}

	case BlockingModeRefused:
		resp.Rcode = dns.RcodeRefused
		// No answer section -- server refuses

	default: // BlockingModeNull (default, recommended)
		resp.Rcode = dns.RcodeSuccess
		if len(query.Question) > 0 {
			qtype := dns.RRToType(query.Question[0])
			qname := query.Question[0].Header().Name
			switch qtype {
			case dns.TypeA:
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.Header{
						Name:  qname,
						Class: dns.ClassINET,
						TTL:   ttl,
					},
					A: rdata.A{Addr: netip.AddrFrom4([4]byte{0, 0, 0, 0})},
				})
			case dns.TypeAAAA:
				resp.Answer = append(resp.Answer, &dns.AAAA{
					Hdr: dns.Header{
						Name:  qname,
						Class: dns.ClassINET,
						TTL:   ttl,
					},
					AAAA: rdata.AAAA{Addr: netip.IPv6Unspecified()},
				})
			default:
				// NODATA for all other types -- domain exists, no records
			}
		}
	}

	return resp
}

// ExtractMinTTL returns the minimum TTL from all answer and authority
// records in a DNS message. Returns 0 if no records are found.
func ExtractMinTTL(msg *dns.Msg) uint32 {
	ttl, _ := LowestTTL(msg)
	return ttl
}
