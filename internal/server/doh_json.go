// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// Text forms of the JSON API: names and types in the ?name= and ?type=
// parameters, and names and record data in replies. They are those of a zone
// file (RFC 1035 s5.1, RFC 3597 s5, RFC 4343 s2.1). The DNS library holds a
// name as its label octets joined with dots, with no escapes.

// parseQueryType converts a type mnemonic, a number or the "TYPEnnn" form (RFC
// 3597 s5) to a type. It returns 0, which is reserved (RFC 6895 s3.1), for
// anything else.
func parseQueryType(s string) uint16 {
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return uint16(n)
	}
	t, err := dnsutil.StringToType(s)
	if err != nil {
		return 0
	}
	return t
}

// newJSONQuery returns a query for name, as the library holds it, and qtype,
// which may be one the library does not know.
func newJSONQuery(name string, qtype uint16) *dns.Msg {
	if query := dnsutil.SetQuestion(new(dns.Msg), name, qtype); query != nil {
		return query
	}
	rr := &dns.RFC3597{Hdr: dns.Header{Name: name, Class: dns.ClassINET}}
	rr.RRType = qtype
	query := new(dns.Msg)
	query.RecursionDesired = true
	query.Question = []dns.RR{rr}
	return query
}

// unescapeName reads the escapes "\X" and "\DDD" in name (RFC 1035 s5.1) and
// returns it fully qualified, as the library holds it. ok is false for a bad
// escape, an empty label, a label over 63 octets, a name over 255 octets (RFC
// 1035 s2.3.4), and a label with a dot in it, which the library cannot hold.
func unescapeName(name string) (fqdn string, ok bool) {
	if name == "." {
		return name, true
	}
	b := make([]byte, 0, len(name)+1)
	start := 0 // of the label
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '.' {
			if n := len(b) - start; n == 0 || n > 63 {
				return "", false
			}
			b = append(b, '.')
			start = len(b)
			continue
		}
		if c == '\\' {
			var size int
			if c, size = readEscape(name[i+1:]); size == 0 {
				return "", false
			}
			i += size
		}
		if c == '.' {
			return "", false
		}
		b = append(b, c)
	}
	if n := len(b) - start; n > 63 || (n == 0 && start == 0) {
		return "", false
	} else if n > 0 {
		b = append(b, '.')
	}
	// On the wire each dot is a length octet, and the root label adds one.
	return string(b), len(b)+1 <= 255
}

// readEscape returns the octet that s, the text after a "\", stands for and how
// many characters of s it takes: one, or three for "DDD". size is 0 for a bad
// escape.
func readEscape(s string) (c byte, size int) {
	if s == "" {
		return 0, 0
	}
	if s[0] < '0' || s[0] > '9' {
		return s[0], 1
	}
	if len(s) < 3 {
		return 0, 0
	}
	n, err := strconv.ParseUint(s[:3], 10, 8)
	if err != nil {
		return 0, 0
	}
	return byte(n), 3
}

// presentName returns a name the library holds in text form (RFC 4343 s2.1):
// "\" is escaped, and every octet that is not printable ASCII is written as
// "\DDD".
func presentName(name string) string {
	return escapeOctets(name, false)
}

// presentMailbox is presentName for a mailbox name (RFC 1035 s3.3), in which
// the library has already escaped the dots.
func presentMailbox(name string) string {
	return escapeOctets(name, true)
}

func escapeOctets(s string, dotsEscaped bool) string {
	special := func(i int) bool {
		if s[i] == '\\' {
			return !dotsEscaped || i+1 == len(s) || s[i+1] != '.'
		}
		return s[i] <= ' ' || s[i] > '~'
	}
	n := 0
	for n < len(s) && !special(n) {
		n++
	}
	if n == len(s) {
		return s
	}
	var sb strings.Builder
	sb.WriteString(s[:n])
	for ; n < len(s); n++ {
		switch c := s[n]; {
		case !special(n):
			sb.WriteByte(c)
		case c == '\\':
			sb.WriteString(`\\`)
		default:
			fmt.Fprintf(&sb, `\%03d`, c)
		}
	}
	return sb.String()
}

// quoteOctets returns s as a quoted character-string (RFC 1035 s5.1).
func quoteOctets(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c < ' ' || c > '~':
			fmt.Fprintf(&sb, `\%03d`, c)
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

// certTypes are the CERT certificate types (RFC 4398 s2.1).
var certTypes = map[uint16]string{
	1: "PKIX", 2: "SPKI", 3: "PGP", 4: "IPKIX", 5: "ISPKI", 6: "IPGP", 7: "ACPKIX", 8: "IACPKIX", 253: "URI", 254: "OID",
}

// wireData returns the RDATA of rr in wire form.
func wireData(rr dns.RR) []byte {
	rr = rr.Clone()
	rr.Header().Name = "."
	m := &dns.Msg{Answer: []dns.RR{rr}}
	if m.Pack() != nil {
		return nil
	}
	return dnsmsg.Wire(m)[12+1+10:] // message header, root name, record header
}

// genericData returns RDATA in the generic form (RFC 3597 s5).
func genericData(rdata []byte) string {
	return strings.TrimSuffix(fmt.Sprintf(`\# %d %s`, len(rdata), hex.EncodeToString(rdata)), " ")
}

// rrDataString returns the RDATA of an RR in the text form its RFC defines, or
// in the generic form when there is none. It is the library's text, except
// where that is not the RFC's.
func rrDataString(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.CAA: // RFC 8659 s4.1
		if !isAlphanumeric(r.Tag) {
			return genericData(wireData(rr))
		}
		return fmt.Sprintf("%d %s %s", r.Flag, r.Tag, quoteOctets(r.Value))
	case *dns.URI: // RFC 7553 s4.4
		return fmt.Sprintf("%d %d %s", r.Priority, r.Weight, quoteOctets(r.Target))
	case *dns.CERT:
		certType, ok := certTypes[r.Type]
		if !ok {
			certType = strconv.Itoa(int(r.Type))
		}
		return strings.TrimSuffix(fmt.Sprintf("%s %d %d %s", certType, r.KeyTag, r.Algorithm, r.Certificate), " ")
	case *dns.X25: // RFC 1183 s3.1; the library has escaped the string
		return `"` + r.PSDNAddress + `"`
	case *dns.GPOS: // RFC 1712 s3; the same
		return `"` + r.Longitude + `" "` + r.Latitude + `" "` + r.Altitude + `"`
	case *dns.NULL, *dns.NXT, *dns.TKEY, *dns.TSIG, *dns.DELEG, *dns.DELEGPARAM: // no settled text form
		return genericData(wireData(rr))
	case *dns.TXT:
		if len(r.Txt) == 0 {
			return genericData(nil)
		}
	case *dns.LOC:
		if r.Version != 0 { // only version 0 has a text form (RFC 1876 s2)
			return genericData(wireData(rr))
		}
	case *dns.HIP:
		if r.Hit == "" || r.PublicKey == "" { // its text would be ambiguous
			return genericData(wireData(rr))
		}
		hip := r.HIP
		hip.RendezvousServers = make([]string, len(r.RendezvousServers))
		for i, name := range r.RendezvousServers {
			hip.RendezvousServers[i] = presentName(name)
		}
		return hip.String()
	case *dns.RFC3597:
		return strings.TrimSuffix(r.RFC3597.String(), " ") // a length of 0 has no hex
	}
	data := rr.Data()
	if data == nil {
		return genericData(nil)
	}
	return strings.TrimSuffix(presentNames(data).String(), " ") // an empty last field
}

func isAlphanumeric(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; (c < 'a' || c > 'z') && (s[i] < '0' || s[i] > '9') {
			return false
		}
	}
	return s != ""
}

// presentNames returns data with the names in it in text form.
func presentNames(data dns.RDATA) dns.RDATA {
	v := reflect.ValueOf(data)
	if v.Kind() != reflect.Struct {
		return data
	}
	var changed reflect.Value
	for i := range v.NumField() {
		if v.Field(i).Kind() != reflect.String {
			continue
		}
		name := v.Field(i).String()
		text := name
		switch v.Type().Field(i).Tag.Get("dns") {
		case "name", "cname":
			text = presentName(name)
		case "mname":
			text = presentMailbox(name)
		}
		if text == name {
			continue
		}
		if !changed.IsValid() {
			changed = reflect.New(v.Type()).Elem()
			changed.Set(v)
		}
		changed.Field(i).SetString(text)
	}
	if !changed.IsValid() {
		return data
	}
	return changed.Interface().(dns.RDATA)
}
