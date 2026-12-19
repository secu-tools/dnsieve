// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package speed

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// --speed entry syntax: domain[/TYPE[+TYPE...]], e.g. "example.com/TXT+NS".
// Neither separator needs quoting in common shells, and neither occurs in a
// domain name.
const (
	targetTypeSep = "/"
	typeListSep   = "+"
)

// Target is one domain to test and the record types to query for it.
type Target struct {
	Domain string
	Types  []uint16
}

// String renders the target the way it is listed before the test runs,
// e.g. "example.com (TXT, NS)".
func (t Target) String() string {
	names := make([]string, len(t.Types))
	for i, qt := range t.Types {
		names[i] = dnsutil.TypeToString(qt)
	}
	return t.Domain + " (" + strings.Join(names, ", ") + ")"
}

// queryCount is the number of queries the targets send to one upstream.
func queryCount(targets []Target) int {
	n := 0
	for _, t := range targets {
		n += len(t.Types)
	}
	return n
}

// defaultQueryTypes returns the record types queried for a domain given
// without "/TYPE": A and AAAA, or only the family bootstrap_ip_family pins.
func defaultQueryTypes(ipFamily string) []uint16 {
	switch ipFamily {
	case "ipv4":
		return []uint16{dns.TypeA}
	case "ipv6":
		return []uint16{dns.TypeAAAA}
	default:
		return []uint16{dns.TypeA, dns.TypeAAAA}
	}
}

// familyQueryType is the single record type the startup test queries.
func familyQueryType(ipFamily string) uint16 {
	if ipFamily == "ipv6" {
		return dns.TypeAAAA
	}
	return dns.TypeA
}

// ParseTargets parses --speed entries. An entry without "/TYPE" gets
// defaultQueryTypes(ipFamily). Every invalid entry is reported.
func ParseTargets(entries []string, ipFamily string) ([]Target, error) {
	targets := make([]Target, 0, len(entries))
	var errs []error
	for _, entry := range entries {
		t, err := parseTarget(strings.TrimSpace(entry), ipFamily)
		if err != nil {
			errs = append(errs, fmt.Errorf("%q: %w", entry, err))
			continue
		}
		targets = append(targets, t)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return targets, nil
}

func parseTarget(entry, ipFamily string) (Target, error) {
	name, typeList, hasTypes := strings.Cut(entry, targetTypeSep)
	name = strings.TrimSpace(name)
	if name == "" {
		return Target{}, errors.New("missing domain")
	}
	// "example.com/TXT,NS" is split on the comma before it gets here, which
	// leaves "NS" looking like a domain.
	if !hasTypes && !strings.Contains(name, ".") {
		if _, err := dnsutil.StringToType(name); err == nil {
			return Target{}, fmt.Errorf("looks like a record type, not a domain; join record types with %q, e.g. example.com/TXT%sNS", typeListSep, typeListSep)
		}
	}
	domain, err := queryName(name)
	if err != nil {
		return Target{}, err
	}
	if !hasTypes {
		return Target{Domain: domain, Types: defaultQueryTypes(ipFamily)}, nil
	}
	if strings.TrimSpace(typeList) == "" {
		return Target{}, fmt.Errorf("no record type after %q", targetTypeSep)
	}
	if strings.Contains(typeList, targetTypeSep) {
		return Target{}, fmt.Errorf("more than one %q; separate record types with %q", targetTypeSep, typeListSep)
	}
	var types []uint16
	for _, name := range strings.Split(typeList, typeListSep) {
		qt, err := parseQueryType(name)
		if err != nil {
			return Target{}, err
		}
		if !slices.Contains(types, qt) {
			types = append(types, qt)
		}
	}
	return Target{Domain: domain, Types: types}, nil
}

// queryName returns the name to query. An internationalized name is queried
// in its ASCII (punycode) form; an ASCII name is used as typed, so names a
// hostname check would reject, such as _dmarc.example.com, still work.
func queryName(name string) (string, error) {
	if strings.IndexFunc(name, func(r rune) bool { return r >= utf8.RuneSelf }) < 0 {
		if hasEmptyLabel(name) {
			return "", fmt.Errorf("empty label in domain %q", name)
		}
		return name, nil
	}
	// IDNA mapping drops ignorable code points (variation selectors, soft
	// hyphens), so a label made only of them converts to an empty one.
	ascii, ok := dnsmsg.LookupASCII(name)
	if !ok || hasEmptyLabel(ascii) {
		return "", fmt.Errorf("invalid internationalized domain %q", name)
	}
	return ascii, nil
}

// hasEmptyLabel reports whether name, less one trailing dot, is empty or
// has an empty label. The root, ".", has none.
func hasEmptyLabel(name string) bool {
	if name == "." {
		return false
	}
	name = strings.TrimSuffix(name, ".")
	return name == "" || slices.Contains(strings.Split(name, "."), "")
}

// parseQueryType parses a record type name (case-insensitive) or the
// RFC 3597 form TYPEnnn.
func parseQueryType(s string) (uint16, error) {
	name := strings.TrimSpace(s)
	if name == "" {
		return 0, fmt.Errorf("empty record type (check for a stray %q)", typeListSep)
	}
	qt, err := dnsutil.StringToType(name)
	if err != nil {
		return 0, fmt.Errorf("unknown record type %q", s)
	}
	switch qt {
	case dns.TypeNone, dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeIXFR, dns.TypeAXFR:
		return 0, fmt.Errorf("record type %s cannot be queried", dnsutil.TypeToString(qt))
	}
	return qt, nil
}
