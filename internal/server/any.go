// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// rfc8482CPU is the CPU field of the synthesized HINFO record (RFC 8482
// section 4.2); its OS field is empty, to keep the reply small.
const rfc8482CPU = "RFC8482"

// minimalANY returns the RFC 8482 answer to an ANY query when
// query_handling.any_queries says to answer it here, or nil to process the
// query as usual. The answer is one synthesized HINFO record at the query
// name (section 4.2), with query_handling.any_ttl as its TTL; nothing is
// sent upstream. ANY queries are rarely used for real lookups but their
// large answers make them a favorite of amplification attacks, which is why
// the RFC exists.
//
// "minimal_udp" answers so over UDP only: over TCP, DoT and DoH the source
// address cannot be spoofed, so an ANY query there goes upstream (section
// 4.4 allows a responder to behave differently by transport).
//
// A name DNSieve already knows to be blocked gets nil too, so the blocking
// steps answer it as they would a query of any other type (see
// knownBlocked).
func (h *Handler) minimalANY(ctx context.Context, query *dns.Msg, qname string) *dns.Msg {
	// Class IN only: a record of class ANY or NONE (a QCLASS of ANY) is not
	// valid in an answer; other classes take the usual path.
	if dns.RRToType(query.Question[0]) != dns.TypeANY || query.Question[0].Header().Class != dns.ClassINET {
		return nil
	}
	switch h.cfg.QueryHandling.ANYQueries {
	case config.ANYForward:
		return nil
	case config.ANYMinimalUDP:
		if meta := ClientMetaFrom(ctx); meta == nil || !meta.UDP {
			return nil
		}
	}
	if h.knownBlocked(query, qname) {
		return nil
	}
	q := query.Question[0].Header()
	resp := dnsmsg.NewReply(query)
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{&dns.HINFO{
		Hdr:   dns.Header{Name: q.Name, Class: q.Class, TTL: ttlSetting(h.cfg.QueryHandling.ANYTTL)},
		HINFO: rdata.HINFO{Cpu: rfc8482CPU},
	}}
	return resp
}

// knownBlocked reports whether DNSieve already knows qname to be blocked
// without asking an upstream: the blacklist lists it, or the upstreams
// blocked a lookup of another record type of it (blocking.block_all_types).
// The whitelist takes precedence over both, as in process.
func (h *Handler) knownBlocked(query *dns.Msg, qname string) bool {
	return !h.whitelisted(qname) && (h.blacklisted(qname) || h.blockedName(query) != nil)
}

// whitelisted reports whether the whitelist lists qname (process step 1).
func (h *Handler) whitelisted(qname string) bool {
	return h.whitelistResolver != nil && h.whitelistResolver.IsWhitelisted(qname)
}

// blacklisted reports whether the blacklist lists qname (process step 2).
func (h *Handler) blacklisted(qname string) bool {
	return h.blacklist != nil && h.blacklist.Contains(qname)
}

// blockedName returns the block of query's name from a lookup of another
// record type (blocking.block_all_types; process step 3a), or nil.
func (h *Handler) blockedName(query *dns.Msg) *cache.Entry {
	if !h.gate.nameBlocks {
		return nil
	}
	return h.cache.BlockedName(query)
}
