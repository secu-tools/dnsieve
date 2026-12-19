// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Block signal keywords accepted in an upstream's block_signals list. Every
// entry is one signal: a single condition, or several joined with "+" that
// must all match. A response that matches any one signal is a block.
const (
	// SignalDefault expands to DefaultBlockSignalNames. It cannot be joined
	// with "+".
	SignalDefault = "default"
	// SignalNone turns block detection off for the upstream. It must be the
	// only entry.
	SignalNone = "none"

	// SignalNullIP matches an A record of 0.0.0.0 or an AAAA record of ::
	// in the answer section.
	SignalNullIP = "null_ip"
	// SignalNXDomain matches any NXDOMAIN.
	SignalNXDomain = "nxdomain"
	// SignalNXDomainNoSOA matches an NXDOMAIN with an empty authority
	// section (Quad9 convention; a genuine NXDOMAIN carries the zone SOA).
	SignalNXDomainNoSOA = "nxdomain_no_soa"
	// SignalNoData matches NOERROR with an empty answer section.
	SignalNoData = "nodata"
	// SignalRefused matches the REFUSED rcode.
	SignalRefused = "refused"
	// SignalServFail matches the SERVFAIL rcode.
	SignalServFail = "servfail"

	// SignalPrefixIP takes an IPv4 or IPv6 address or CIDR prefix and
	// matches an A or AAAA record in the answer section inside it.
	SignalPrefixIP = "ip:"
	// SignalPrefixRcode takes an rcode name (REFUSED, NOTIMP, ...) or number.
	SignalPrefixRcode = "rcode:"
	// SignalPrefixEDE takes an Extended DNS Error info code (RFC 8914),
	// 0-65535, and matches an EDE option carrying it.
	SignalPrefixEDE = "ede:"
	// SignalPrefixCNAME takes a domain name and matches a CNAME record in
	// the answer section whose target is that name or a subdomain of it.
	SignalPrefixCNAME = "cname:"

	signalJoin = "+"
)

// DefaultBlockSignalNames is the signal set an upstream uses when its
// block_signals list is absent or empty, or names "default". It is the set
// DNSieve applied to every upstream before block signals were configurable.
var DefaultBlockSignalNames = []string{
	"ede:15", // Blocked
	"ede:16", // Censored
	"ede:17", // Filtered
	SignalNullIP,
	SignalNXDomainNoSOA,
	SignalRefused,
}

// condKind identifies what one condition of a signal tests.
type condKind uint8

const (
	condRcode condKind = iota
	condNXDomainNoSOA
	condNoData
	condNullIP
	condIP
	condEDE
	condCNAME
)

// condition is one test in a signal. Only the fields its kind uses are set.
type condition struct {
	kind   condKind
	rcode  uint16       // condRcode
	ede    uint16       // condEDE
	prefix netip.Prefix // condIP
	name   string       // condCNAME: lowercase ASCII, no trailing dot
	text   string       // canonical spelling, for logs and dedup
}

// impliedRcode reports the rcode a response must have for c to match, if
// any. Two conditions in one signal that imply different rcodes can never
// match together.
func (c condition) impliedRcode() (uint16, bool) {
	switch c.kind {
	case condRcode:
		return c.rcode, true
	case condNXDomainNoSOA:
		return dns.RcodeNameError, true
	case condNoData:
		return dns.RcodeSuccess, true
	}
	return 0, false
}

// blockSignal is one configured signal: every condition must match.
type blockSignal struct {
	text  string
	conds []condition
}

// BlockSignals is the compiled block-signal set of one upstream. A nil
// *BlockSignals uses the default set (DefaultBlockSignalNames); an empty
// non-nil one (NoBlockSignals) never reports a block.
type BlockSignals struct {
	signals []blockSignal
}

var defaultBlockSignals = compileDefaultBlockSignals()

// compileDefaultBlockSignals parses DefaultBlockSignalNames. It calls
// parseSignal directly: ParseBlockSignals expands "default" from the result.
func compileDefaultBlockSignals() *BlockSignals {
	out := &BlockSignals{}
	for _, name := range DefaultBlockSignalNames {
		sig, err := parseSignal(name)
		if err != nil {
			panic("dnsmsg: invalid built-in block signal " + name + ": " + err.Error())
		}
		out.signals = append(out.signals, sig)
	}
	return out
}

// DefaultBlockSignals returns the default signal set.
func DefaultBlockSignals() *BlockSignals { return defaultBlockSignals }

// NoBlockSignals returns a set that never reports a block, for a resolver
// that does no filtering (the whitelist resolver) or an upstream configured
// with "none".
func NoBlockSignals() *BlockSignals { return noBlockSignals }

var noBlockSignals = &BlockSignals{}

func (s *BlockSignals) list() []blockSignal {
	if s == nil {
		return defaultBlockSignals.signals
	}
	return s.signals
}

// Names returns the canonical spelling of each signal in the set, in
// configured order, or ["none"] for a set that never blocks.
func (s *BlockSignals) Names() []string {
	list := s.list()
	if len(list) == 0 {
		return []string{SignalNone}
	}
	names := make([]string, len(list))
	for i, sig := range list {
		names[i] = sig.text
	}
	return names
}

// String joins Names with ", ".
func (s *BlockSignals) String() string {
	return strings.Join(s.Names(), ", ")
}

// ParseBlockSignals compiles an upstream's block_signals list. An absent or
// empty list gives the default set. Entries are case-insensitive and
// surrounding spaces are ignored; a repeated signal is kept once. Every
// invalid entry is reported in the returned error.
func ParseBlockSignals(entries []string) (*BlockSignals, error) {
	if len(entries) == 0 {
		return defaultBlockSignals, nil
	}

	out := &BlockSignals{}
	seen := make(map[string]bool)
	var errs []error
	sawNone := false

	add := func(sig blockSignal) {
		if !seen[sig.text] {
			seen[sig.text] = true
			out.signals = append(out.signals, sig)
		}
	}

	for i, raw := range entries {
		entry := strings.ToLower(strings.TrimSpace(raw))
		switch entry {
		case SignalNone:
			sawNone = true
			continue
		case SignalDefault:
			for _, sig := range defaultBlockSignals.signals {
				add(sig)
			}
			continue
		}
		sig, err := parseSignal(entry)
		if err != nil {
			errs = append(errs, fmt.Errorf("block_signals[%d] %q: %w", i, raw, err))
			continue
		}
		add(sig)
	}

	if sawNone && len(entries) > 1 {
		errs = append(errs, fmt.Errorf("block_signals: %q must be the only entry", SignalNone))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// parseSignal parses one entry: conditions joined with "+".
func parseSignal(entry string) (blockSignal, error) {
	if entry == "" {
		return blockSignal{}, errors.New("empty signal")
	}
	parts := strings.Split(entry, signalJoin)
	sig := blockSignal{conds: make([]condition, 0, len(parts))}
	texts := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		c, err := parseCondition(part)
		if err != nil {
			return blockSignal{}, err
		}
		sig.conds = append(sig.conds, c)
		texts = append(texts, c.text)
	}
	if err := checkRcodeConflict(sig.conds); err != nil {
		return blockSignal{}, err
	}
	sig.text = strings.Join(texts, signalJoin)
	return sig, nil
}

// checkRcodeConflict rejects a signal whose conditions require two
// different rcodes, since no response could match it.
func checkRcodeConflict(conds []condition) error {
	var firstRcode uint16
	firstText := ""
	for _, c := range conds {
		rc, ok := c.impliedRcode()
		switch {
		case !ok:
		case firstText == "":
			firstRcode, firstText = rc, c.text
		case rc != firstRcode:
			return fmt.Errorf("%q and %q require different rcodes, so the signal can never match", firstText, c.text)
		}
	}
	return nil
}

// parseCondition parses one condition (already lowercased and trimmed).
func parseCondition(part string) (condition, error) {
	switch part {
	case "":
		return condition{}, fmt.Errorf("empty condition (check for a stray %q)", signalJoin)
	case SignalDefault, SignalNone:
		return condition{}, fmt.Errorf("%q cannot be joined with %q; list it as its own entry", part, signalJoin)
	case SignalNullIP:
		return condition{kind: condNullIP, text: part}, nil
	case SignalNXDomain:
		return condition{kind: condRcode, rcode: dns.RcodeNameError, text: part}, nil
	case SignalNXDomainNoSOA:
		return condition{kind: condNXDomainNoSOA, text: part}, nil
	case SignalNoData:
		return condition{kind: condNoData, text: part}, nil
	case SignalRefused:
		return condition{kind: condRcode, rcode: dns.RcodeRefused, text: part}, nil
	case SignalServFail:
		return condition{kind: condRcode, rcode: dns.RcodeServerFailure, text: part}, nil
	}

	switch {
	case strings.HasPrefix(part, SignalPrefixIP):
		return parseIPCondition(strings.TrimPrefix(part, SignalPrefixIP))
	case strings.HasPrefix(part, SignalPrefixRcode):
		return parseRcodeCondition(strings.TrimPrefix(part, SignalPrefixRcode))
	case strings.HasPrefix(part, SignalPrefixEDE):
		return parseEDECondition(strings.TrimPrefix(part, SignalPrefixEDE))
	case strings.HasPrefix(part, SignalPrefixCNAME):
		return parseCNAMECondition(strings.TrimPrefix(part, SignalPrefixCNAME))
	}
	return condition{}, fmt.Errorf("unknown signal %q (want %s, %s, %s, %s, %s, %s, %s<addr or prefix>, %s<name or number>, %s<code>, %s<domain>, %s or %s)",
		part, SignalNullIP, SignalNXDomain, SignalNXDomainNoSOA, SignalNoData, SignalRefused, SignalServFail,
		SignalPrefixIP, SignalPrefixRcode, SignalPrefixEDE, SignalPrefixCNAME, SignalDefault, SignalNone)
}

// ParseAddrOrPrefix parses a CIDR prefix, or a bare address taken as a
// full-length prefix, with the host bits cleared. A zoned address is
// refused, and an IPv4-mapped prefix (::ffff:a.b.c.d/n, n >= 96) is taken
// as the IPv4 one, so it also matches plain IPv4 addresses.
func ParseAddrOrPrefix(v string) (netip.Prefix, error) {
	var prefix netip.Prefix
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid ip prefix %q: %w", v, err)
		}
		prefix = p.Masked()
	} else {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid ip address %q: %w", v, err)
		}
		if addr.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("ip address %q must not carry a zone", v)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix, nil
}

func parseIPCondition(v string) (condition, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return condition{}, errors.New("ip: needs an address or CIDR prefix")
	}
	prefix, err := ParseAddrOrPrefix(v)
	if err != nil {
		return condition{}, err
	}
	text := SignalPrefixIP + prefix.Addr().String()
	if prefix.Bits() != prefix.Addr().BitLen() {
		text = SignalPrefixIP + prefix.String()
	}
	return condition{kind: condIP, prefix: prefix, text: text}, nil
}

// maxRcode is the largest rcode an EDNS(0) response can carry: 4 header
// bits plus 8 extended bits (RFC 6891 s6.1.3).
const maxRcode = 1<<12 - 1

func parseRcodeCondition(v string) (condition, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return condition{}, errors.New("rcode: needs a name or number")
	}
	var rcode uint16
	if isDigits(v) {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil || n > maxRcode {
			return condition{}, fmt.Errorf("rcode %s out of range 0-%d", v, maxRcode)
		}
		rcode = uint16(n)
	} else {
		name := strings.ToUpper(v)
		if name == "NOTIMP" { // RFC 1035 spelling; the library says NOTIMPL
			name = "NOTIMPL"
		}
		rc, ok := dns.StringToRcode[name]
		if !ok {
			return condition{}, fmt.Errorf("unknown rcode %q", v)
		}
		rcode = rc
	}
	text := SignalPrefixRcode + strconv.Itoa(int(rcode))
	if name, ok := dns.RcodeToString[rcode]; ok {
		text = SignalPrefixRcode + strings.ToLower(name)
	}
	return condition{kind: condRcode, rcode: rcode, text: text}, nil
}

func parseEDECondition(v string) (condition, error) {
	v = strings.TrimSpace(v)
	n, err := strconv.ParseUint(v, 10, 16) // base 10: no sign, space or "_"
	if err != nil {
		return condition{}, fmt.Errorf("ede: needs an info code 0-65535, got %q", v)
	}
	return condition{kind: condEDE, ede: uint16(n), text: SignalPrefixEDE + strconv.FormatUint(n, 10)}, nil
}

// isDigits reports whether v is a non-empty run of ASCII digits.
func isDigits(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// validCNAMEDomain reports whether ascii, the lookup form of a cname: domain
// without its trailing dot, is a usable DNS name: no empty label, every
// label at most 63 octets and the name at most 253 (RFC 1035 s2.3.4), and
// stable under a second IDNA conversion, so its canonical spelling parses
// back to the same name.
func validCNAMEDomain(ascii string) bool {
	if len(ascii) > 253 || !dnsutil.IsName(ascii) {
		return false
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	again, ok := LookupASCII(ascii)
	return ok && again == ascii
}

func parseCNAMECondition(v string) (condition, error) {
	v = strings.TrimSuffix(strings.TrimSpace(v), ".")
	if v == "" {
		return condition{}, errors.New("cname: needs a domain name")
	}
	ascii, ok := LookupASCII(v)
	if !ok || !validCNAMEDomain(ascii) {
		return condition{}, fmt.Errorf("invalid cname domain %q", v)
	}
	return condition{kind: condCNAME, name: ascii, text: SignalPrefixCNAME + ascii}, nil
}

// Warnings describes signals in the set that are likely to block names the
// upstream did not mean to block. They are not errors: the operator may know
// the upstream answers that way only for blocks.
func (s *BlockSignals) Warnings() []string {
	var out []string
	for _, sig := range s.list() {
		if w := signalWarning(sig); w != "" {
			out = append(out, fmt.Sprintf("block signal %q %s", sig.text, w))
		}
	}
	return out
}

// signalWarning returns why a single-condition signal is risky, or "".
// A signal with more than one condition is narrowed by the others.
func signalWarning(sig blockSignal) string {
	if len(sig.conds) != 1 {
		return ""
	}
	c := sig.conds[0]
	switch c.kind {
	case condNoData:
		return "matches every empty answer, such as AAAA for an IPv4-only name, so names that merely lack a record type are blocked"
	case condIP:
		if c.prefix.Bits() == 0 {
			return "matches every address of its family, so every A or AAAA answer is blocked"
		}
	case condRcode:
		switch c.rcode {
		case dns.RcodeSuccess:
			return "matches every successful answer, so every name is blocked"
		case dns.RcodeNameError:
			return "matches every NXDOMAIN, including names that do not exist"
		case dns.RcodeServerFailure:
			return "matches every SERVFAIL, so an upstream failure blocks the name"
		}
	}
	return ""
}

// match returns the first signal that msg matches, or "".
func (s *BlockSignals) match(msg *dns.Msg) string {
	for _, sig := range s.list() {
		if signalMatches(sig, msg) {
			return sig.text
		}
	}
	return ""
}

func signalMatches(sig blockSignal, msg *dns.Msg) bool {
	for _, c := range sig.conds {
		if !conditionMatches(c, msg) {
			return false
		}
	}
	return true
}

func conditionMatches(c condition, msg *dns.Msg) bool {
	switch c.kind {
	case condRcode:
		return msg.Rcode == c.rcode
	case condNXDomainNoSOA:
		return msg.Rcode == dns.RcodeNameError && len(msg.Ns) == 0
	case condNoData:
		return msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0
	case condNullIP:
		return answerHasAddr(msg, netip.Addr.IsUnspecified)
	case condIP:
		return answerHasAddr(msg, func(a netip.Addr) bool {
			return c.prefix.Contains(a) || c.prefix.Contains(a.Unmap())
		})
	case condEDE:
		return hasEDE(msg, c.ede)
	case condCNAME:
		return answerHasCNAMEUnder(msg, c.name)
	}
	return false
}

// answerHasAddr reports whether an A or AAAA record in the answer section
// holds an address for which match returns true.
func answerHasAddr(msg *dns.Msg, match func(netip.Addr) bool) bool {
	for _, rr := range msg.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if match(a.Addr) {
				return true
			}
		case *dns.AAAA:
			if match(a.Addr) {
				return true
			}
		}
	}
	return false
}

func hasEDE(msg *dns.Msg, code uint16) bool {
	for _, rr := range msg.Pseudo {
		if ede, ok := rr.(*dns.EDE); ok && ede.InfoCode == code {
			return true
		}
	}
	return false
}

// answerHasCNAMEUnder reports whether a CNAME in the answer section points
// at name or a subdomain of it.
func answerHasCNAMEUnder(msg *dns.Msg, name string) bool {
	for _, rr := range msg.Answer {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		target := strings.TrimSuffix(LowerName(c.Target), ".")
		// target is name, or ends in "." + name (checked without building it).
		if strings.HasSuffix(target, name) &&
			(len(target) == len(name) || target[len(target)-len(name)-1] == '.') {
			return true
		}
	}
	return false
}
