// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
)

// -- RFC 7871: EDNS Client Subnet --

func ecs(addr string, source, scope uint8) *dns.SUBNET {
	a := netip.MustParseAddr(addr)
	family := uint16(1)
	if a.Is6() {
		family = 2
	}
	return &dns.SUBNET{Family: family, Netmask: source, Scope: scope, Address: a}
}

// TestRFC7871_ClientSubnet: what each mode sends upstream for a client's
// option, and whether the reply carries one. A query's SCOPE is 0 and its
// address has no bits beyond SOURCE (section 6).
func TestRFC7871_ClientSubnet(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		cfg    config.ECSConfig
		client *dns.SUBNET
		want   *dns.SUBNET // nil: no option upstream
		echo   bool
	}{
		{"strip", config.ECSConfig{Mode: "strip"}, ecs("8.8.4.0", 24, 0), nil, false},
		{"forward", config.ECSConfig{Mode: "forward"}, ecs("8.8.4.0", 24, 0), ecs("8.8.4.0", 24, 0), true},
		{"forward IPv6", config.ECSConfig{Mode: "forward"}, ecs("2001:4860::", 32, 0), ecs("2001:4860::", 32, 0), true},
		{"forward, no option", config.ECSConfig{Mode: "forward"}, nil, nil, false},
		{"substitute", config.ECSConfig{Mode: "substitute", Subnet: "8.8.8.0/24"}, ecs("8.8.4.0", 24, 0), ecs("8.8.8.0", 24, 0), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			addr, up := startProxy(t, func(q *dns.Msg, network string) *dns.Msg {
				resp := answers(hostA)(q, network)
				if o := option[*dns.SUBNET](q); o != nil {
					resp.Pseudo = append(resp.Pseudo, &dns.SUBNET{Family: o.Family, Netmask: o.Netmask, Scope: o.Netmask, Address: o.Address})
				}
				return resp
			}, func(c *config.Config) { c.Privacy.ECS = tc.cfg })
			q := ednsQuery("host.example.", dns.TypeA)
			if tc.client != nil {
				q.Pseudo = append(q.Pseudo, tc.client)
			}
			m := exchange(t, "udp", addr, q)
			wantAnswer(t, m, hostA)
			got := option[*dns.SUBNET](lastQuery(t, up).Msg)
			switch {
			case tc.want == nil && got != nil:
				t.Errorf("upstream query carries %v, want no option", got)
			case tc.want != nil && (got == nil || got.Address != tc.want.Address || got.Netmask != tc.want.Netmask || got.Scope != 0):
				t.Errorf("upstream query carries %v, want %v", got, tc.want)
			}
			o := option[*dns.SUBNET](m)
			if (o != nil) != tc.echo {
				t.Errorf("reply carries %v, want an option: %v", o, tc.echo)
			}
			if o != nil && (o.Address != tc.client.Address || o.Netmask != tc.client.Netmask || o.Scope != tc.client.Netmask) {
				t.Errorf("reply carries %v, want the client's subnet with the upstream's scope", o)
			}
		})
	}
}

// TestRFC7871_S7_3_CachedPerSubnet: an answer tailored to one subnet is not
// given to a client of another.
func TestRFC7871_S7_3_CachedPerSubnet(t *testing.T) {
	t.Parallel()
	addr, up := startProxy(t, answers(hostA), func(c *config.Config) { c.Privacy.ECS.Mode = "forward" })
	for _, subnet := range []string{"8.8.4.0", "8.8.8.0", "8.8.4.0"} {
		exchange(t, "udp", addr, ednsQuery("host.example.", dns.TypeA, ecs(subnet, 24, 0)))
	}
	wantCalls(t, up, 2)
}
