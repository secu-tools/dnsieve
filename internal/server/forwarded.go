// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// maxForwardedHops is the most addresses of a forwarding header read.
// Requests pass a handful of proxies at most; the bound keeps the work on a
// header stuffed with entries small (headers are capped at 4 KB anyway).
const maxForwardedHops = 32

// forwarded is downstream.doh.forwarded: it takes the client address of a
// DoH request from the header a trusted reverse proxy sets. nil when off.
type forwarded struct {
	header  string // canonical header name (config.Header*)
	trusted config.PrefixSet
	// ignored rate limits the warning about the header arriving from an
	// address that is not a trusted proxy.
	ignored rateNote
}

// newForwarded builds the forwarded handling from cfg, or returns nil when
// it is off. A bad trusted_proxies list trusts nothing.
func newForwarded(cfg *config.Config) *forwarded {
	f := cfg.Downstream.DoH.Forwarded
	if !f.Enabled {
		return nil
	}
	trusted, _ := config.ParsePrefixList(f.TrustedProxies) // empty on error
	return &forwarded{header: f.CanonicalHeader(), trusted: trusted}
}

// trusts reports whether addr is a trusted proxy.
func (f *forwarded) trusts(addr netip.Addr) bool {
	return f != nil && f.trusted.Contains(addr)
}

// client returns the address of the client a request from peer was made
// for, and whether it came from the header (ok). An invalid address with ok
// set means a trusted proxy sent the header but named no client that can
// be read: the caller refuses the request rather than serve it as the
// proxy, which access_control allows. Only a trusted proxy's header
// is believed. The addresses in it are read from the right, the most
// recently added first: each trusted proxy is skipped, and the first other
// address is the client. A client can add any address it likes on the
// left, but not to the right of what the proxy appended, so it cannot pass
// for another client (dnsdist CVE-2026-85562 came from believing what the
// client wrote: the first header line, ahead of the line the proxy
// appended). When every address is a trusted proxy, the leftmost is the
// client. An address that is malformed or obfuscated (RFC 7239 s6.3)
// before an untrusted one is found leaves the client unknown; so does a
// value a client broke on purpose, such as an unterminated quote that
// swallows the element the proxy appended.
func (f *forwarded) client(peer netip.Addr, h http.Header, logger *logging.Logger) (netip.Addr, bool) {
	if f == nil {
		return peer, false
	}
	values := h.Values(f.header)
	if len(values) == 0 {
		return peer, false
	}
	if !f.trusted.Contains(peer) {
		if n, due := f.ignored.tick(); due && logger != nil {
			logger.Warnf("Ignored the %s header of %d DoH request(s) in the last %s from address(es) not in downstream.doh.forwarded.trusted_proxies (last: %s)",
				f.header, n, rateNoteEvery, peer)
		}
		return peer, false
	}
	hops := forwardedHops(f.header, values)
	var client netip.Addr
	for i := len(hops) - 1; i >= 0 && i >= len(hops)-maxForwardedHops; i-- {
		addr, ok := parseForwardedAddr(hops[i])
		if !ok {
			return netip.Addr{}, true // unknown: fail closed
		}
		client = addr
		if !f.trusted.Contains(addr) {
			return addr, true
		}
	}
	return client, true // every hop read is a trusted proxy (invalid if none)
}

// forwardedHops returns the client addresses a forwarding header lists,
// leftmost (the original client) first, as written: still quoted or
// bracketed, maybe with a port. Repeated header lines are one list, in
// order (RFC 9110 s5.3).
func forwardedHops(header string, values []string) []string {
	switch header {
	case config.HeaderXRealIP:
		// One address, set (not appended) by the proxy: the last line.
		return []string{strings.TrimSpace(values[len(values)-1])}
	case config.HeaderForwarded:
		var hops []string
		for _, v := range values {
			for _, elem := range splitQuoted(v, ',') {
				hops = append(hops, forwardedFor(elem))
			}
		}
		return hops
	}
	var hops []string
	for _, v := range values {
		for _, hop := range strings.Split(v, ",") {
			hops = append(hops, strings.TrimSpace(hop))
		}
	}
	return hops
}

// forwardedFor returns the for= value of one Forwarded element (RFC 7239
// s4), unquoted, or "" when it has none.
func forwardedFor(elem string) string {
	for _, pair := range splitQuoted(elem, ';') {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "for") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = strings.ReplaceAll(v[1:len(v)-1], `\`, "") // quoted-pair (RFC 9110 s5.6.4)
		}
		return v
	}
	return ""
}

// splitQuoted splits s at each sep outside a quoted string.
func splitQuoted(s string, sep byte) []string {
	var parts []string
	quoted, escaped, start := false, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case escaped:
			escaped = false
		case c == '\\' && quoted:
			escaped = true
		case c == '"':
			quoted = !quoted
		case c == sep && !quoted:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// parseForwardedAddr parses one address of a forwarding header: an IPv4 or
// IPv6 address, bracketed or not, with or without a port. "unknown" and the
// obfuscated identifiers of RFC 7239 s6.3 do not parse.
func parseForwardedAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap(), true
	}
	if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
		if a, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil && a.Is6() && a.Zone() == "" {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
