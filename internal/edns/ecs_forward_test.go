// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package edns

import (
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
)

func ecsQuery(addr string, bits uint8) *dns.Msg {
	q := makeQuery("example.com.", dns.TypeA)
	q.UDPSize = 1232
	a := netip.MustParseAddr(addr)
	family := uint16(1)
	if a.Is6() {
		family = 2
	}
	q.Pseudo = append(q.Pseudo, &dns.SUBNET{Family: family, Netmask: bits, Address: a})
	return q
}

// TestForwardedECS_OnlyPublicSubnets pins which client subnets "forward" mode
// passes on. Non-public subnets reveal internal addressing and make Google
// Public DNS answer REFUSED, which DNSieve counts as a block.
func TestForwardedECS_OnlyPublicSubnets(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "forward"
	m := NewMiddleware(cfg)

	for _, tc := range []struct {
		addr    string
		bits    uint8
		forward bool
	}{
		{"8.8.4.0", 24, true},
		{"1.2.3.0", 24, true},
		{"2001:4860::", 56, true},
		{"0.0.0.0", 0, true}, // client opts out (RFC 7871 s7.1.2): forwarded as is
		{"::", 0, true},
		{"10.1.2.0", 24, false},
		{"172.16.0.0", 24, false},
		{"192.168.1.0", 24, false},
		{"100.64.1.0", 24, false},
		{"127.0.0.0", 24, false},
		{"169.254.1.0", 24, false},
		{"192.0.2.0", 24, false},
		{"198.51.100.0", 24, false},
		{"203.0.113.0", 24, false},
		{"198.18.0.0", 24, false},
		{"240.0.0.0", 24, false},
		{"fd00::", 56, false},
		{"fe80::", 56, false},
		{"2001:db8::", 56, false},
		{"8.8.4.0", 40, false}, // prefix longer than the address
	} {
		q := ecsQuery(tc.addr, tc.bits)
		got := m.ForwardedECS(q) != nil
		if got != tc.forward {
			t.Errorf("%s/%d: forwarded=%v, want %v", tc.addr, tc.bits, got, tc.forward)
		}
		out := m.PrepareUpstreamQuery(q, "u", false)
		if sent := findPseudoType[*dns.SUBNET](out) != nil; sent != tc.forward {
			t.Errorf("%s/%d: upstream query carries ECS=%v, want %v", tc.addr, tc.bits, sent, tc.forward)
		}
		if key := m.ECSCacheKey(q); (key != "") != tc.forward {
			t.Errorf("%s/%d: ECSCacheKey=%q, want a key only when forwarded", tc.addr, tc.bits, key)
		}
	}
}

// TestECSCacheKey pins that the key names the masked forwarded prefix (host
// bits a client leaves set do not split the cache) and that no other mode
// keys by ECS.
func TestECSCacheKey(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "forward"
	m := NewMiddleware(cfg)
	if got := m.ECSCacheKey(ecsQuery("8.8.4.77", 24)); got != "ECS=8.8.4.0/24" {
		t.Errorf("ECSCacheKey = %q, want ECS=8.8.4.0/24", got)
	}
	if got := m.ECSCacheKey(makeQuery("example.com.", dns.TypeA)); got != "" {
		t.Errorf("a query without ECS got key %q", got)
	}
	for _, mode := range []string{"strip", "substitute"} {
		c := defaultTestConfig()
		c.Privacy.ECS.Mode = mode
		c.Privacy.ECS.Subnet = "8.8.4.0/24"
		if got := NewMiddleware(c).ECSCacheKey(ecsQuery("8.8.4.0", 24)); got != "" {
			t.Errorf("mode %s: ECSCacheKey = %q, want none", mode, got)
		}
	}
}

// TestProcessUpstreamResponse_ECSEchoByMode pins which modes pass an upstream's
// echoed ECS option on. Only "forward" sent the client's own subnet; in
// "substitute" mode the echo is the operator's configured subnet.
func TestProcessUpstreamResponse_ECSEchoByMode(t *testing.T) {
	for mode, keep := range map[string]bool{"strip": false, "forward": true, "substitute": false} {
		cfg := defaultTestConfig()
		cfg.Privacy.ECS.Mode = mode
		cfg.Privacy.ECS.Subnet = "1.2.3.0/24"
		resp := new(dns.Msg)
		resp.Pseudo = append(resp.Pseudo, &dns.SUBNET{Family: 1, Netmask: 24, Scope: 24, Address: netip.MustParseAddr("1.2.3.0")})
		NewMiddleware(cfg).ProcessUpstreamResponse(resp)
		if got := findPseudoType[*dns.SUBNET](resp) != nil; got != keep {
			t.Errorf("mode %s: echoed ECS kept=%v, want %v", mode, got, keep)
		}
	}
}

// TestDropUnsolicitedECS pins that a client that sent no ECS never receives
// one, while a client that sent one keeps the echo, and other options stay.
func TestDropUnsolicitedECS(t *testing.T) {
	newResp := func() *dns.Msg {
		r := new(dns.Msg)
		r.Pseudo = append(r.Pseudo, &dns.NSID{Nsid: "6162"},
			&dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr("8.8.4.0")}, &dns.EDE{InfoCode: 0})
		return r
	}

	resp := newResp()
	DropUnsolicitedECS(makeQuery("example.com.", dns.TypeA), resp)
	if findPseudoType[*dns.SUBNET](resp) != nil {
		t.Error("ECS kept for a client that sent none")
	}
	if findPseudoType[*dns.NSID](resp) == nil || findPseudoType[*dns.EDE](resp) == nil {
		t.Error("other options must be kept")
	}

	resp = newResp()
	DropUnsolicitedECS(ecsQuery("8.8.4.0", 24), resp)
	if findPseudoType[*dns.SUBNET](resp) == nil {
		t.Error("ECS dropped for a client that sent one")
	}
}
