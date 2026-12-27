// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"encoding/hex"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
)

// -- RFC 5001: DNS Name Server Identifier --

// TestRFC5001_S2_NSID: the option is sent only to a client that asked for it
// (section 2.2), and is not passed on to the upstream unless the forward mode
// says so.
func TestRFC5001_S2_NSID(t *testing.T) {
	t.Parallel()
	upstreamID, ownID := hex.EncodeToString([]byte("upstream")), hex.EncodeToString([]byte("own"))
	for _, tc := range []struct {
		mode      string
		want      string // NSID for a client that asked, "" for none
		forwarded bool
	}{
		{"strip", "", false},
		{"forward", upstreamID, true},
		{"substitute", ownID, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			addr, up := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
				resp := answers(hostA)(q, network)
				resp.Pseudo = append(resp.Pseudo, &dns.NSID{Nsid: upstreamID}) // asked or not
				return resp
			}, func(c *config.Config) {
				c.Cache.Enabled = false
				c.Privacy.NSID = config.NSIDConfig{Mode: tc.mode, Value: "own"}
			})
			var got string
			if o := option[*dns.NSID](exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA, &dns.NSID{}))); o != nil {
				got = o.Nsid
			}
			if got != tc.want {
				t.Errorf("client asked: NSID %q, want %q", got, tc.want)
			}
			if sent := option[*dns.NSID](lastQuery(t, up).Msg) != nil; sent != tc.forwarded {
				t.Errorf("NSID in the upstream query: %v, want %v", sent, tc.forwarded)
			}
			if option[*dns.NSID](exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA))) != nil {
				t.Error("NSID sent to a client that did not ask")
			}
		})
	}
}
