// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"strings"

	"codeberg.org/miekg/dns"
)

// scrubMaxChain is the most names of a CNAME/DNAME chain Scrub follows.
// Resolvers give up far sooner (most after 8 to 16 links), so a longer chain
// only comes from a broken or hostile upstream; the bound also keeps the
// work Scrub does on a crafted answer small.
const scrubMaxChain = 64

// Scrub removes from resp, an upstream answer to query, the records it
// should not contain, and returns how many it removed. A record is kept
// when it answers the question, as a resolver's scrubber keeps it (Unbound
// and BIND do the same before caching):
//
//   - Answer section: records at the query name and along its CNAME and
//     DNAME chain (RFC 1034 s3.6.2, RFC 6672), of the query type (any type
//     for an ANY query) or the CNAME and DNAME records forming the chain.
//   - Authority section: SOA, NS and DS records of a zone at or above a
//     name on the chain, and NSEC and NSEC3 records within such a zone (the
//     zone of a kept SOA or NS record, or the signer of a kept signature):
//     the negative-answer and DNSSEC proofs of RFC 2308, RFC 4035 and
//     RFC 5155.
//   - Additional section: A and AAAA records of a name a kept NS, MX, SRV,
//     SVCB or HTTPS record points to.
//
// In every section an RRSIG is kept with the RRset it covers, so a
// validating client can still validate what is left. EDNS (the OPT record)
// lives apart, in resp.Pseudo, and is untouched.
func Scrub(query, resp *dns.Msg) int {
	if resp == nil || len(query.Question) != 1 {
		return 0
	}
	qname := LowerName(query.Question[0].Header().Name)
	qtype := dns.RRToType(query.Question[0])
	if scrubClean(resp, qname, qtype) {
		return 0
	}
	return scrubAll(resp, qname, qtype)
}

// scrubAll is Scrub without the scrubClean shortcut. Each section is
// scrubbed against what was kept of the sections before it.
func scrubAll(resp *dns.Msg, qname string, qtype uint16) int {
	before := len(resp.Answer) + len(resp.Ns) + len(resp.Extra)

	chain := scrubChain(resp.Answer, qname, qtype)
	resp.Answer = scrubAnswer(resp.Answer, chain, qtype)

	// The sets are made here and filled by the helpers, which keeps them on
	// the stack.
	above, zones := make(map[string]bool), make(map[string]bool)
	addZonesAbove(above, chain.names)
	addProvingZones(zones, above, resp.Answer)
	addProvingZones(zones, above, resp.Ns)
	resp.Ns = scrubAuthority(resp.Ns, above, zones)

	targets := make(map[string]bool)
	addTargets(targets, resp.Answer)
	addTargets(targets, resp.Ns)
	resp.Extra = scrubAdditional(resp.Extra, targets)

	return before - len(resp.Answer) - len(resp.Ns) - len(resp.Extra)
}

// scrubAnswer keeps the records of the type asked for (any type for ANY) at
// the names on the chain, and the CNAME and DNAME records forming it.
func scrubAnswer(answer []dns.RR, chain chainNames, qtype uint16) []dns.RR {
	return keepWithSigs(answer, func(rr dns.RR, owner string) bool {
		switch t := dns.RRToType(rr); {
		case t == dns.TypeCNAME:
			return chain.names[owner]
		case t == dns.TypeDNAME && chain.dnames[owner]:
			return true
		default:
			return chain.names[owner] && (qtype == dns.TypeANY || t == qtype)
		}
	})
}

// addZonesAbove adds to above the zones a name in names may belong to: each
// ancestor of one, the names themselves included.
func addZonesAbove(above, names map[string]bool) {
	for name := range names {
		for a := range ancestors(name) {
			above[a] = true
		}
	}
}

// addProvingZones adds to zones those the authority section may prove things
// in: the zones in above that own an SOA or NS record in section, or signed
// a record there.
func addProvingZones(zones, above map[string]bool, section []dns.RR) {
	for _, rr := range section {
		zone := ""
		switch r := rr.(type) {
		case *dns.SOA, *dns.NS:
			zone = LowerName(rr.Header().Name)
		case *dns.RRSIG:
			zone = LowerName(r.SignerName)
		}
		if above[zone] {
			zones[zone] = true
		}
	}
}

// scrubAuthority keeps the SOA, NS and DS records of the zones in above and
// the NSEC and NSEC3 records within those in zones.
func scrubAuthority(ns []dns.RR, above, zones map[string]bool) []dns.RR {
	return keepWithSigs(ns, func(rr dns.RR, owner string) bool {
		switch rr.(type) {
		case *dns.SOA, *dns.NS, *dns.DS:
			return above[owner]
		case *dns.NSEC, *dns.NSEC3:
			return inZones(zones, owner)
		}
		return false
	})
}

// inZones reports whether name is at or below a zone in zones.
func inZones(zones map[string]bool, name string) bool {
	found := false
	for a := range ancestors(name) {
		if zones[a] {
			found = true
			break
		}
	}
	return found
}

// addTargets adds to targets the names the records of section point to (see
// additionalTarget).
func addTargets(targets map[string]bool, section []dns.RR) {
	for _, rr := range section {
		if t := additionalTarget(rr); t != "" {
			targets[t] = true
		}
	}
}

// scrubAdditional keeps the A and AAAA records of the names in targets.
func scrubAdditional(extra []dns.RR, targets map[string]bool) []dns.RR {
	return keepWithSigs(extra, func(rr dns.RR, owner string) bool {
		switch rr.(type) {
		case *dns.A, *dns.AAAA:
			return targets[owner]
		}
		return false
	})
}

// scrubClean reports, without allocating, whether resp is an answer Scrub
// keeps whole in the common shapes: answer records at the query name of the
// query type (any type for ANY) and signatures of them, no additional
// records, and
// in the authority section at most SOA records of a zone above the name
// (a negative answer, RFC 2308).
func scrubClean(resp *dns.Msg, qname string, qtype uint16) bool {
	if len(resp.Extra) != 0 {
		return false
	}
	// A signature is kept only with what it signs, except in the answer to
	// an ANY or RRSIG query.
	data, sigs := false, false
	for _, rr := range resp.Answer {
		if !strings.EqualFold(rr.Header().Name, qname) {
			return false
		}
		t := dns.RRToType(rr)
		if sig, ok := rr.(*dns.RRSIG); ok && qtype != dns.TypeRRSIG {
			t, sigs = sig.TypeCovered, true
		} else {
			data = true
		}
		if t != qtype && qtype != dns.TypeANY {
			return false
		}
	}
	if sigs && !data && qtype != dns.TypeANY {
		return false
	}
	for _, rr := range resp.Ns {
		if _, ok := rr.(*dns.SOA); !ok || !isAncestor(rr.Header().Name, qname) {
			return false
		}
	}
	return true
}

// isAncestor reports whether zone is name or one of its ancestors, ignoring
// case.
func isAncestor(zone, name string) bool {
	for a := range ancestors(name) {
		if strings.EqualFold(a, zone) {
			return true
		}
	}
	return false
}

// chainNames is the CNAME/DNAME chain of a question in an answer section.
type chainNames struct {
	// names are the names on the chain, lowercased: the query name and each
	// CNAME target followed from it.
	names map[string]bool
	// dnames are the owners of the DNAME records the chain passes through.
	dnames map[string]bool
}

// scrubChain follows the chain from qname through the CNAME records of
// answer, and notes each DNAME record above a name on it (the CNAME it
// synthesizes, RFC 6672 s3.4, is followed as any other). The CNAME of a
// CNAME query is the answer, not a link, so it is not followed.
func scrubChain(answer []dns.RR, qname string, qtype uint16) chainNames {
	c := chainNames{names: map[string]bool{qname: true}, dnames: map[string]bool{}}
	cnames := make(map[string][]string)
	dnames := make(map[string]bool)
	for _, rr := range answer {
		owner := LowerName(rr.Header().Name)
		switch r := rr.(type) {
		case *dns.CNAME:
			cnames[owner] = append(cnames[owner], LowerName(r.Target))
		case *dns.DNAME:
			dnames[owner] = true
		}
	}
	queue := []string{qname}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for a := range ancestors(name) {
			if a != name && dnames[a] {
				c.dnames[a] = true
			}
		}
		if qtype == dns.TypeCNAME {
			continue
		}
		for _, target := range cnames[name] {
			if !c.names[target] && len(c.names) < scrubMaxChain {
				c.names[target] = true
				queue = append(queue, target)
			}
		}
	}
	return c
}

// keepWithSigs returns the records of rrs that keep accepts, in order, plus
// each RRSIG covering a kept RRset (same owner and the covered type). An
// RRSIG keep accepts itself (the answer to an RRSIG query) is kept too. keep
// gets each record with its owner name lowercased. It filters in place.
func keepWithSigs(rrs []dns.RR, keep func(rr dns.RR, owner string) bool) []dns.RR {
	type rrset struct {
		owner string
		typ   uint16
	}
	owners := make([]string, len(rrs))
	kept := make(map[rrset]bool)
	for i, rr := range rrs {
		owners[i] = LowerName(rr.Header().Name)
		if _, sig := rr.(*dns.RRSIG); !sig && keep(rr, owners[i]) {
			kept[rrset{owners[i], dns.RRToType(rr)}] = true
		}
	}
	out := rrs[:0]
	for i, rr := range rrs {
		key := rrset{owners[i], dns.RRToType(rr)}
		sig, isSig := rr.(*dns.RRSIG)
		if isSig {
			key.typ = sig.TypeCovered
		}
		if kept[key] || (isSig && keep(rr, owners[i])) {
			out = append(out, rr)
		}
	}
	clear(rrs[len(out):]) // drop references to the removed records
	return out
}

// additionalTarget returns the lowercased name whose addresses rr invites in
// the additional section (RFC 1035 s3.3.9 and s3.3.11, RFC 2782, RFC 9460
// s4.1), or "".
func additionalTarget(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.NS:
		return LowerName(r.Ns)
	case *dns.MX:
		return LowerName(r.Mx)
	case *dns.SRV:
		return LowerName(r.Target)
	case *dns.SVCB:
		return svcbTarget(r.Header().Name, r.Target)
	case *dns.HTTPS:
		return svcbTarget(r.Header().Name, r.Target)
	}
	return ""
}

// svcbTarget is the name an SVCB or HTTPS record points to: its target, or
// its own owner when the target is "." (RFC 9460 s2.5).
func svcbTarget(owner, target string) string {
	if target == "." {
		return LowerName(owner)
	}
	return LowerName(target)
}

// ancestors yields name and each of its ancestors up to the root, for a
// fully qualified name. An escaped dot ("\.") inside a label does not end
// it.
func ancestors(name string) func(yield func(string) bool) {
	return func(yield func(string) bool) {
		if name == "" || name == "." {
			yield(".")
			return
		}
		start := 0
		for i := 0; i < len(name); i++ {
			switch name[i] {
			case '\\':
				i++ // the escaped character, or the first of \DDD
			case '.':
				if !yield(name[start:]) {
					return
				}
				start = i + 1
			}
		}
		yield(".")
	}
}
