// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// linearSet is the plain one-by-one check the compiled set must agree with.
type linearSet []netip.Prefix

func (l linearSet) contains(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, p := range l {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func mustPrefixSet(t testing.TB, entries ...string) PrefixSet {
	t.Helper()
	s, err := ParsePrefixList(entries)
	if err != nil {
		t.Fatalf("ParsePrefixList(%q): %v", entries, err)
	}
	return s
}

// checkCompiled fails unless each family's ranges are sorted, disjoint and
// separated by at least one address, i.e. fully merged.
func checkCompiled(t *testing.T, s PrefixSet) {
	t.Helper()
	checkSpans(t, "IPv4", s.v4)
	checkSpans(t, "IPv6", s.v6)
}

func checkSpans[K key[K]](t *testing.T, family string, ranges []span[K]) {
	t.Helper()
	for i, r := range ranges {
		if r.hi.less(r.lo) {
			t.Fatalf("%s range %d ends before it starts: %+v", family, i, r)
		}
		if i == 0 {
			continue
		}
		after, ok := ranges[i-1].hi.next()
		if !ok || !after.less(r.lo) {
			t.Fatalf("%s ranges %d and %d overlap or touch: %+v, %+v", family, i-1, i, ranges[i-1], r)
		}
	}
}

func TestPrefixSet_Lookups(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
		in, out []string
	}{
		{"empty set", nil, nil, []string{"10.0.0.1", "::1"}},
		{"single address", []string{"192.0.2.7"},
			[]string{"192.0.2.7", "::ffff:192.0.2.7"}, []string{"192.0.2.6", "192.0.2.8"}},
		{"prefix bounds", []string{"10.1.0.0/16"},
			[]string{"10.1.0.0", "10.1.255.255", "10.1.128.3"}, []string{"10.0.255.255", "10.2.0.0"}},
		{"host bits are masked", []string{"10.1.2.3/16"}, []string{"10.1.0.0", "10.1.255.255"}, []string{"10.2.0.0"}},
		{"lowest and highest IPv4", []string{"0.0.0.0/32", "255.255.255.255/32"},
			[]string{"0.0.0.0", "255.255.255.255"}, []string{"0.0.0.1", "255.255.255.254"}},
		{"top IPv4 block", []string{"255.255.255.0/24", "255.255.254.0/24"},
			[]string{"255.255.254.0", "255.255.255.255"}, []string{"255.255.253.255"}},
		{"all IPv4", []string{"0.0.0.0/0"}, []string{"0.0.0.0", "8.8.8.8", "255.255.255.255"}, []string{"::1"}},
		{"all IPv6 holds no IPv4", []string{"::/0"},
			[]string{"::", "2001:db8::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}, []string{"1.2.3.4", "::ffff:1.2.3.4"}},
		{"highest IPv6", []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"},
			[]string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}, []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"}},
		{"IPv6 bounds across the 64-bit halves", []string{"2001:db8:0:1::/64"},
			[]string{"2001:db8:0:1::", "2001:db8:0:1:ffff:ffff:ffff:ffff"}, []string{"2001:db8:0:0:ffff:ffff:ffff:ffff", "2001:db8:0:2::"}},
		{"IPv6 prefix shorter than 64", []string{"2001:db8::/33"},
			[]string{"2001:db8::", "2001:db8:7fff:ffff:ffff:ffff:ffff:ffff"}, []string{"2001:db8:8000::", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"mapped entry becomes IPv4", []string{"::ffff:10.0.0.0/104"},
			[]string{"10.1.2.3", "::ffff:10.1.2.3"}, []string{"11.0.0.0"}},
		{"zoned client address", []string{"fe80::/10"}, []string{"fe80::1%eth0", "febf::1"}, []string{"fec0::1"}},
		{"both families", []string{"10.0.0.0/8", "fd00::/8"},
			[]string{"10.9.9.9", "fd12::1"}, []string{"11.0.0.1", "fe00::1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := mustPrefixSet(t, tc.entries...)
			checkCompiled(t, s)
			for _, a := range tc.in {
				if !s.Contains(netip.MustParseAddr(a)) {
					t.Errorf("Contains(%s) = false, want true", a)
				}
			}
			for _, a := range tc.out {
				if s.Contains(netip.MustParseAddr(a)) {
					t.Errorf("Contains(%s) = true, want false", a)
				}
			}
		})
	}
	var zero PrefixSet
	if zero.Contains(netip.MustParseAddr("10.0.0.1")) || zero.Contains(netip.Addr{}) {
		t.Error("the zero PrefixSet holds an address")
	}
	if s := mustPrefixSet(t, "0.0.0.0/0"); s.Contains(netip.Addr{}) {
		t.Error("an invalid address matched 0.0.0.0/0")
	}
}

// Overlapping, nested and adjacent prefixes collapse into as few ranges as
// the addresses allow.
func TestPrefixSet_Merges(t *testing.T) {
	consecutive := make([]string, 0, 256)
	for i := range 256 {
		consecutive = append(consecutive, fmt.Sprintf("10.0.%d.0/24", 255-i))
	}
	cases := []struct {
		name    string
		entries []string
		ranges  int
	}{
		{"256 consecutive /24s, unsorted", consecutive, 1},
		{"nested", []string{"10.1.2.3", "10.0.0.0/8", "10.1.0.0/16"}, 1},
		{"duplicates", []string{"192.0.2.0/24", "192.0.2.0/24", "192.0.2.9"}, 1},
		{"adjacent", []string{"192.0.2.0/25", "192.0.2.128/25"}, 1},
		{"gap of one address", []string{"192.0.2.0/32", "192.0.2.2/32"}, 2},
		{"adjacent IPv6 halves", []string{"2001:db8::/33", "2001:db8:8000::/33"}, 1},
		{"IPv6 across the 64-bit halves", []string{"2001:db8:0:0::/64", "2001:db8:0:1::/64"}, 1},
		{"families never merge", []string{"0.0.0.0/0", "::/0"}, 2},
		{"default allow list", DefaultAccessControlAllow(), 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := mustPrefixSet(t, tc.entries...)
			checkCompiled(t, s)
			if got := s.Ranges(); got != tc.ranges {
				t.Errorf("Ranges() = %d, want %d", got, tc.ranges)
			}
		})
	}
	s := mustPrefixSet(t, consecutive...)
	if !s.Contains(netip.MustParseAddr("10.0.0.0")) || !s.Contains(netip.MustParseAddr("10.0.255.255")) ||
		s.Contains(netip.MustParseAddr("10.1.0.0")) {
		t.Error("merged /24s do not cover exactly 10.0.0.0/16")
	}
}

func TestPrefixSet_CoversAFamily(t *testing.T) {
	for _, tc := range []struct {
		entries []string
		want    bool
	}{
		{[]string{"0.0.0.0/0"}, true},
		{[]string{"::/0"}, true},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{[]string{"::/1", "8000::/1", "10.0.0.0/8"}, true},
		{[]string{"0.0.0.0/1"}, false},
		{DefaultAccessControlAllow(), false},
		{nil, false},
	} {
		s := mustPrefixSet(t, tc.entries...)
		if got := s.CoversAFamily(); got != tc.want {
			t.Errorf("CoversAFamily(%q) = %v, want %v", tc.entries, got, tc.want)
		}
	}
}

func TestPrefixSet_BadEntryGivesEmptySet(t *testing.T) {
	s, err := ParsePrefixList([]string{"10.0.0.0/8", "not-an-address"})
	if err == nil {
		t.Fatal("expected an error")
	}
	if s.Ranges() != 0 || s.Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Error("a list with a bad entry still holds addresses")
	}
}

// randomPrefix returns a prefix near one of a few base addresses, so that
// random lists overlap, nest and touch often.
func randomPrefix(r *rand.Rand) netip.Prefix {
	var b [16]byte
	if r.IntN(2) == 0 {
		bases := [][4]byte{{10, 0, 0, 0}, {10, 0, 255, 0}, {192, 168, 0, 0}, {0, 0, 0, 0}, {255, 255, 255, 0}, {172, 16, 0, 0}}
		v := bases[r.IntN(len(bases))]
		v[2] ^= byte(r.IntN(4))
		v[3] = byte(r.IntN(256))
		bits := 32 - r.IntN(33)
		if r.IntN(4) != 0 {
			bits = 16 + r.IntN(17) // mostly longer prefixes
		}
		return netip.PrefixFrom(netip.AddrFrom4(v), bits).Masked()
	}
	bases := []string{"2001:db8::", "fd00::", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00", "2001:db8:0:0:ffff:ffff:ffff:ff00"}
	b = netip.MustParseAddr(bases[r.IntN(len(bases))]).As16()
	b[7] ^= byte(r.IntN(4))
	b[15] = byte(r.IntN(256))
	bits := 128 - r.IntN(129)
	if r.IntN(4) != 0 {
		bits = 56 + r.IntN(73)
	}
	return netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked()
}

// lastAddr returns the highest address in p, worked out byte by byte.
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().AsSlice()
	for i := range a {
		if hostBits := len(a)*8 - p.Bits() - (len(a)-1-i)*8; hostBits >= 8 {
			a[i] = 0xff
		} else if hostBits > 0 {
			a[i] |= byte(1<<hostBits - 1)
		}
	}
	out, _ := netip.AddrFromSlice(a)
	return out
}

// probes returns addresses on and around every prefix bound, plus random
// ones near the same bases.
func probes(r *rand.Rand, list linearSet) []netip.Addr {
	var out []netip.Addr
	for _, p := range list {
		first, last := p.Addr(), lastAddr(p)
		out = append(out, first, last, first.Prev(), last.Next())
		if first.Is4() {
			out = append(out, netip.AddrFrom16(first.As16()), netip.AddrFrom16(last.Next().As16()))
		} else {
			out = append(out, first.WithZone("eth0"))
		}
	}
	for range 64 {
		out = append(out, randomPrefix(r).Addr())
	}
	return out
}

// The compiled set answers exactly like checking each prefix in turn, for
// thousands of random lists built to overlap, nest and touch.
func TestPrefixSet_MatchesLinearCheck(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for round := range 2000 {
		list := make(linearSet, 1+r.IntN(60))
		entries := make([]string, len(list))
		for i := range list {
			list[i] = randomPrefix(r)
			entries[i] = list[i].String()
		}
		s := mustPrefixSet(t, entries...)
		checkCompiled(t, s)
		for _, ip := range probes(r, list) {
			if got, want := s.Contains(ip), list.contains(ip); got != want {
				t.Fatalf("round %d: Contains(%s) = %v, want %v; list %q", round, ip, got, want, entries)
			}
		}
	}
}

// FuzzPrefixSet checks the compiled set against the one-by-one check for
// any list and address. Each list entry is a family byte, an address and a
// prefix length.
func FuzzPrefixSet(f *testing.F) {
	f.Add([]byte{4, 10, 0, 0, 0, 8, 4, 10, 1, 0, 0, 16}, []byte{10, 1, 2, 3})
	f.Add([]byte{4, 255, 255, 255, 255, 32, 4, 0, 0, 0, 0, 0}, []byte{255, 255, 255, 255})
	f.Add(append([]byte{6}, append(netip.MustParseAddr("2001:db8::").AsSlice(), 33)...), netip.MustParseAddr("2001:db8::1").AsSlice())
	f.Fuzz(func(t *testing.T, data, probe []byte) {
		var list linearSet
		var entries []string
		for len(data) > 0 {
			n := 4
			if data[0]&1 == 0 {
				n = 16
			}
			if len(data) < 2+n {
				break
			}
			a, _ := netip.AddrFromSlice(data[1 : 1+n])
			p := netip.PrefixFrom(a, int(data[1+n])%(n*8+1))
			data = data[2+n:]
			// Go through the config parser, as a config file entry does.
			parsed, err := dnsmsg.ParseAddrOrPrefix(p.String())
			if err != nil {
				t.Fatalf("ParseAddrOrPrefix(%s): %v", p, err)
			}
			list = append(list, parsed)
			entries = append(entries, p.String())
		}
		s, err := ParsePrefixList(entries)
		if err != nil {
			t.Fatalf("ParsePrefixList(%q): %v", entries, err)
		}
		checkCompiled(t, s)
		ip, ok := netip.AddrFromSlice(probe)
		if !ok {
			return
		}
		for _, a := range []netip.Addr{ip, ip.Prev(), ip.Next()} {
			if got, want := s.Contains(a), list.contains(a); got != want {
				t.Fatalf("Contains(%s) = %v, want %v; list %q", a, got, want, entries)
			}
		}
	})
}

// benchList returns n IPv4 /24s (or IPv6 /64s) with gaps between them, so
// nothing merges and the set really holds n ranges, and lookups that land
// inside them.
func benchList(n int, v6 bool) ([]string, []netip.Addr) {
	entries := make([]string, n)
	for i := range n {
		if v6 {
			entries[i] = fmt.Sprintf("2001:db8:%x:%x::/64", i>>15, (i&0x7fff)*2)
		} else {
			entries[i] = fmt.Sprintf("%d.%d.%d.0/24", 10+(i*2)>>16, (i*2)>>8&0xff, (i*2)&0xff)
		}
	}
	r := rand.New(rand.NewPCG(3, 4))
	probe := make([]netip.Addr, 1024)
	for i := range probe {
		p := netip.MustParsePrefix(entries[r.IntN(n)])
		probe[i] = p.Addr().Next()
		if i%2 == 1 {
			probe[i] = lastAddr(p).Next() // in a gap: a miss
		}
	}
	return entries, probe
}

func benchContains(b *testing.B, n int, v6 bool) {
	entries, probe := benchList(n, v6)
	s := mustPrefixSet(b, entries...)
	if s.Ranges() != n {
		b.Fatalf("Ranges() = %d, want %d", s.Ranges(), n)
	}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		s.Contains(probe[i&1023])
		i++
	}
}

func BenchmarkPrefixSet_Default(b *testing.B) {
	s := mustPrefixSet(b, DefaultAccessControlAllow()...)
	probe := []netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("203.0.113.9"),
		netip.MustParseAddr("fd00::1"), netip.MustParseAddr("2001:db8::9")}
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		s.Contains(probe[i&3])
		i++
	}
}

func BenchmarkPrefixSet_IPv4(b *testing.B) {
	for _, n := range []int{100, 1000, 10000, 100000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) { benchContains(b, n, false) })
	}
}

func BenchmarkPrefixSet_IPv6(b *testing.B) {
	for _, n := range []int{100, 1000, 10000, 100000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) { benchContains(b, n, true) })
	}
}

// BenchmarkPrefixSet_Linear10000 is the one-by-one check, for comparison.
func BenchmarkPrefixSet_Linear10000(b *testing.B) {
	entries, probe := benchList(10000, false)
	list := make(linearSet, len(entries))
	for i, e := range entries {
		list[i] = netip.MustParsePrefix(e)
	}
	i := 0
	for b.Loop() {
		list.contains(probe[i&1023])
		i++
	}
}
