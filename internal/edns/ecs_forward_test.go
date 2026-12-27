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
		out := m.PrepareUpstreamQuery(q, "u", TransportUDP)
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

// TestDropUnsolicited pins that a client receives ECS and NSID only when its
// query carried that option (RFC 7871, RFC 5001 s2.2), and that other options
// stay.
func TestDropUnsolicited(t *testing.T) {
	ecs := &dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr("8.8.4.0")}
	for _, tc := range []struct {
		name              string
		asked             []dns.RR
		wantECS, wantNSID bool
	}{
		{"neither", nil, false, false},
		{"ECS", []dns.RR{ecs}, true, false},
		{"NSID", []dns.RR{&dns.NSID{}}, false, true},
		{"both", []dns.RR{&dns.NSID{}, ecs}, true, true},
	} {
		q := makeQuery("example.com.", dns.TypeA)
		q.Pseudo = append(q.Pseudo, tc.asked...)
		resp := new(dns.Msg)
		resp.Pseudo = append(resp.Pseudo, &dns.NSID{Nsid: "6162"}, ecs, &dns.EDE{InfoCode: 0})
		DropUnsolicited(q, resp)
		if got := findPseudoType[*dns.SUBNET](resp) != nil; got != tc.wantECS {
			t.Errorf("asked for %s: ECS kept=%v, want %v", tc.name, got, tc.wantECS)
		}
		if got := findPseudoType[*dns.NSID](resp) != nil; got != tc.wantNSID {
			t.Errorf("asked for %s: NSID kept=%v, want %v", tc.name, got, tc.wantNSID)
		}
		if findPseudoType[*dns.EDE](resp) == nil {
			t.Errorf("asked for %s: other options must be kept", tc.name)
		}
	}
	DropUnsolicited(makeQuery("example.com.", dns.TypeA), nil) // must not panic
}

// sentECS packs the upstream query built for q and reads its ECS option back
// off the wire, so the result shows the ADDRESS bytes an upstream receives
// rather than the struct before packing.
func sentECS(t *testing.T, m *Middleware, q *dns.Msg) *dns.SUBNET {
	t.Helper()
	out := m.PrepareUpstreamQuery(q, "u", TransportUDP)
	if err := out.Pack(); err != nil {
		t.Fatalf("pack upstream query: %v", err)
	}
	back := new(dns.Msg)
	back.Data = append([]byte(nil), out.Data...)
	if err := back.Unpack(); err != nil {
		t.Fatalf("unpack upstream query: %v", err)
	}
	return findPseudoType[*dns.SUBNET](back)
}

// TestForwardedECS_ClearsHostBitsOnTheWire pins that forward mode sends the
// client's prefix with the address bits past SOURCE PREFIX-LENGTH cleared
// (RFC 7871 s6). The library packs the ADDRESS octets the prefix covers as
// they are, so for a prefix that ends inside an octet a copied option would
// carry the client's host bits upstream, revealing more of its address than
// the prefix it chose and inviting a FORMERR.
func TestForwardedECS_ClearsHostBitsOnTheWire(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "forward"
	m := NewMiddleware(cfg)

	for _, tc := range []struct {
		addr string
		bits uint8
		want string
	}{
		{"8.8.5.77", 23, "8.8.4.0"},
		{"8.8.4.255", 22, "8.8.4.0"},
		{"8.8.4.77", 24, "8.8.4.0"},
		{"8.8.4.77", 32, "8.8.4.77"},
		{"2001:4860:1234:56ff::1", 56, "2001:4860:1234:5600::"},
		{"2001:4860:1234:56ff::1", 52, "2001:4860:1234:5000::"},
	} {
		got := sentECS(t, m, ecsQuery(tc.addr, tc.bits))
		if got == nil {
			t.Errorf("%s/%d: no ECS sent", tc.addr, tc.bits)
			continue
		}
		if got.Address.String() != tc.want || got.Netmask != tc.bits {
			t.Errorf("%s/%d: upstream got %s/%d, want %s/%d", tc.addr, tc.bits, got.Address, got.Netmask, tc.want, tc.bits)
		}
		if key := m.ECSCacheKey(ecsQuery(tc.addr, tc.bits)); key != "ECS="+netip.PrefixFrom(netip.MustParseAddr(tc.want), int(tc.bits)).String() {
			t.Errorf("%s/%d: ECSCacheKey=%q does not name the subnet sent", tc.addr, tc.bits, key)
		}
	}
}

// TestForwardedECS_ScopeIsZero pins that a client's non-zero SCOPE
// PREFIX-LENGTH is not passed on: it MUST be 0 in a query (RFC 7871 s7.1.1).
func TestForwardedECS_ScopeIsZero(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "forward"
	m := NewMiddleware(cfg)

	q := ecsQuery("8.8.4.0", 24)
	findECS(q).Scope = 16
	got := sentECS(t, m, q)
	if got == nil || got.Scope != 0 || got.Family != 1 {
		t.Fatalf("upstream ECS = %v, want family 1, scope 0", got)
	}
}

// TestForwardedECS_LeavesTheClientOptionAlone pins that rebuilding the option
// does not write into the client's query, which the server still uses for
// the reply (DropUnsolicited) and the cache key.
func TestForwardedECS_LeavesTheClientOptionAlone(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "forward"
	m := NewMiddleware(cfg)

	q := ecsQuery("8.8.5.77", 23)
	findECS(q).Scope = 8
	out := m.PrepareUpstreamQuery(q, "u", TransportUDP)
	client := findECS(q)
	if client.Address.String() != "8.8.5.77" || client.Netmask != 23 || client.Scope != 8 {
		t.Errorf("client option changed to %s/%d scope %d", client.Address, client.Netmask, client.Scope)
	}
	if findPseudoType[*dns.SUBNET](out) == client {
		t.Error("the upstream query shares the client's option")
	}
}

// TestForwardedECS_RejectsUnknownFamily pins that an option whose FAMILY is
// neither 1 nor 2 is not forwarded. The library unpacks FAMILY 0 as
// 0.0.0.0 but refuses to pack it, so forwarding it would make the upstream
// query unpackable.
func TestForwardedECS_RejectsUnknownFamily(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "forward"
	m := NewMiddleware(cfg)

	for _, family := range []uint16{0, 3} {
		q := makeQuery("example.com.", dns.TypeA)
		q.UDPSize = 1232
		q.Pseudo = append(q.Pseudo, &dns.SUBNET{Family: family, Netmask: 0, Address: netip.MustParseAddr("0.0.0.0")})
		if m.ForwardedECS(q) != nil {
			t.Errorf("family %d: forwarded", family)
		}
		if key := m.ECSCacheKey(q); key != "" {
			t.Errorf("family %d: ECSCacheKey=%q", family, key)
		}
		out := m.PrepareUpstreamQuery(q, "u", TransportUDP)
		if err := out.Pack(); err != nil {
			t.Errorf("family %d: upstream query does not pack: %v", family, err)
		}
	}
}

// TestSubstituteECS_ClearsHostBits pins that a substitute subnet written with
// host bits set ("8.8.5.77/23") is sent as its network (RFC 7871 s6).
func TestSubstituteECS_ClearsHostBits(t *testing.T) {
	cfg := defaultTestConfig()
	cfg.Privacy.ECS.Mode = "substitute"
	cfg.Privacy.ECS.Subnet = "8.8.5.77/23"
	got := sentECS(t, NewMiddleware(cfg), makeQuery("example.com.", dns.TypeA))
	if got == nil || got.Address.String() != "8.8.4.0" || got.Netmask != 23 || got.Scope != 0 {
		t.Fatalf("upstream ECS = %v, want 8.8.4.0/23 scope 0", got)
	}
}
