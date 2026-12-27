// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

// -- RFC 5891: Internationalizing Domain Names in Applications (IDNA) 2008 --
//
// On the wire an internationalized label is its "xn--" form, an ordinary
// ASCII label. Only the JSON API takes names in Unicode.

// TestRFC5891_ACELabelsAreOrdinary: "xn--" names are passed on unchanged, up
// to the 63-octet label limit, and compared without regard to case.
func TestRFC5891_ACELabelsAreOrdinary(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, nxdomain, nil)
	for _, name := range []string{
		"xn--mnchen-3ya.example.",
		"xn--mnchen-3ya.xn--bcher-kva.example.",
		"xn--" + strings.Repeat("a", 59) + ".example.",
	} {
		before := up.Calls()
		for _, spelling := range []string{name, strings.ToUpper(name)} {
			if m := exchange(t, "udp", addr, makeQuery(spelling, dns.TypeA)); m.Rcode != dns.RcodeNameError {
				t.Errorf("%s: rcode %s, want the upstream's NXDOMAIN", spelling, dns.RcodeToString[m.Rcode])
			}
		}
		if got := lastQuery(t, up).Msg.Question[0].Header().Name; !strings.EqualFold(got, name) {
			t.Errorf("the upstream was asked for %s, want %s", got, name)
		}
		if n := up.Calls() - before; n != 1 {
			t.Errorf("%s: %d upstream queries for two spellings, want 1", name, n)
		}
	}
}

// TestRFC5891_S4_JSONNames: a Unicode name is looked up in its "xn--" form; one
// that IDNA 2008 does not allow is refused without a lookup.
func TestRFC5891_S4_JSONNames(t *testing.T) {
	t.Parallel()
	base, up := startDoHProxy(t, nxdomain, nil)
	for name, want := range map[string]string{
		"m\u00fcnchen.example": "xn--mnchen-3ya.example.",
		"M\u00dcNCHEN.example": "xn--mnchen-3ya.example.",
		"\U0001f600.example":   "",
	} {
		before := up.Calls()
		resp, _ := doHTTP(t, http.MethodGet, base+"?type=TXT&name="+url.QueryEscape(name), nil, "Accept", "application/dns-json")
		if want == "" {
			if resp.StatusCode != http.StatusBadRequest || up.Calls() != before {
				t.Errorf("%q: HTTP %d, %d upstream queries, want 400 and none", name, resp.StatusCode, up.Calls()-before)
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%q: HTTP %d", name, resp.StatusCode)
		}
		if got := lastQuery(t, up).Msg.Question[0].Header().Name; !strings.EqualFold(got, want) {
			t.Errorf("%q: the upstream was asked for %s, want %s", name, got, want)
		}
	}
}
