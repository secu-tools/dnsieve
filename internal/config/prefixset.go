// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// PrefixSet is a set of addresses given as CIDR prefixes, such as
// access_control.allow, compiled for fast lookup.
//
// The list is fixed once loaded, so it is compiled the way an nftables
// interval set is: every prefix becomes a range of addresses, and the
// ranges are sorted and merged wherever they overlap or touch. A lookup is
// then a binary search over a flat array, one per address family: about
// log2(n) comparisons, no allocation and no lock, so a list of 100,000
// prefixes costs only a few more steps than the 8 of the default list.
// Nested and adjacent prefixes (10.0.0.0/8 with 10.1.0.0/16, or 256
// consecutive /24s) collapse into one range and cost nothing.
//
// The zero value is the empty set.
type PrefixSet struct {
	v4 []span[v4key]
	v6 []span[v6key]
}

// ParsePrefixList parses addresses and CIDR prefixes (see
// dnsmsg.ParseAddrOrPrefix) into a PrefixSet. On error the set is empty.
func ParsePrefixList(entries []string) (PrefixSet, error) {
	var s PrefixSet
	for _, e := range entries {
		p, err := dnsmsg.ParseAddrOrPrefix(strings.TrimSpace(e))
		if err != nil {
			return PrefixSet{}, err
		}
		s.add(p)
	}
	s.v4 = compile(s.v4)
	s.v6 = compile(s.v6)
	return s, nil
}

// Contains reports whether ip, unmapped and without its zone, is in the
// set.
func (s *PrefixSet) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	switch {
	case ip.Is4():
		a := ip.As4()
		return contains4(s.v4, v4key(binary.BigEndian.Uint32(a[:])))
	case ip.Is6():
		a := ip.As16()
		return contains6(s.v6, v6key{binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])})
	}
	return false
}

// CoversAFamily reports whether the set holds every IPv4 or every IPv6
// address (0.0.0.0/0, ::/0, or prefixes that add up to one of them).
func (s *PrefixSet) CoversAFamily() bool {
	all4 := len(s.v4) == 1 && s.v4[0] == span[v4key]{0, math.MaxUint32}
	all6 := len(s.v6) == 1 && s.v6[0] == span[v6key]{v6key{}, v6key{math.MaxUint64, math.MaxUint64}}
	return all4 || all6
}

// Ranges returns how many ranges the set was compiled into.
func (s *PrefixSet) Ranges() int { return len(s.v4) + len(s.v6) }

// add appends p's address range, uncompiled. p is masked (see
// dnsmsg.ParseAddrOrPrefix).
func (s *PrefixSet) add(p netip.Prefix) {
	bits := p.Bits()
	if p.Addr().Is4() {
		a := p.Addr().As4()
		lo := v4key(binary.BigEndian.Uint32(a[:]))
		// A shift by 32 or more gives 0 in Go, so a /32 has no host bits.
		s.v4 = append(s.v4, span[v4key]{lo, lo | v4key(math.MaxUint32>>bits)})
		return
	}
	a := p.Addr().As16()
	lo := v6key{binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])}
	host := v6key{math.MaxUint64 >> bits, math.MaxUint64}
	if bits >= 64 {
		host = v6key{0, math.MaxUint64 >> (bits - 64)}
	}
	s.v6 = append(s.v6, span[v6key]{lo, v6key{lo.hi | host.hi, lo.lo | host.lo}})
}

// span is the address range lo..hi, both included.
type span[K key[K]] struct{ lo, hi K }

// key is an address as an unsigned number, so ranges compare in address
// order.
type key[K any] interface {
	comparable
	less(K) bool
	// next returns the key after k; ok is false when k is the last one.
	next() (K, bool)
}

// v4key is an IPv4 address as a number.
type v4key uint32

func (k v4key) less(o v4key) bool { return k < o }

func (k v4key) next() (v4key, bool) { return k + 1, k != math.MaxUint32 }

// v6key is an IPv6 address as a 128-bit number.
type v6key struct{ hi, lo uint64 }

func (k v6key) less(o v6key) bool { return k.hi < o.hi || k.hi == o.hi && k.lo < o.lo }

func (k v6key) next() (v6key, bool) {
	switch {
	case k.lo != math.MaxUint64:
		return v6key{k.hi, k.lo + 1}, true
	case k.hi != math.MaxUint64:
		return v6key{k.hi + 1, 0}, true
	}
	return k, false
}

// compile sorts ranges by start and merges those that overlap or touch, so
// the result is sorted, disjoint and has a gap between any two ranges.
func compile[K key[K]](ranges []span[K]) []span[K] {
	slices.SortFunc(ranges, func(a, b span[K]) int {
		switch {
		case a.lo.less(b.lo):
			return -1
		case b.lo.less(a.lo):
			return 1
		}
		return 0
	})
	out := ranges[:0]
	for _, r := range ranges {
		if n := len(out); n > 0 {
			last := &out[n-1]
			// r overlaps or touches last when r.lo <= last.hi+1; when
			// last runs to the final address, it holds r already.
			if after, ok := last.hi.next(); !ok || !after.less(r.lo) {
				if last.hi.less(r.hi) {
					last.hi = r.hi
				}
				continue
			}
		}
		out = append(out, r)
	}
	return slices.Clip(out)
}

// contains4 and contains6 find the last range starting at or before k and
// check that it reaches k. They are written out per family, not as one
// generic function, so the comparisons inline on this per-query path.
func contains4(ranges []span[v4key], k v4key) bool {
	i, j := 0, len(ranges)
	for i < j {
		m := int(uint(i+j) >> 1)
		if ranges[m].lo <= k {
			i = m + 1
		} else {
			j = m
		}
	}
	return i > 0 && ranges[i-1].hi >= k
}

func contains6(ranges []span[v6key], k v6key) bool {
	i, j := 0, len(ranges)
	for i < j {
		m := int(uint(i+j) >> 1)
		if k.less(ranges[m].lo) {
			j = m
		} else {
			i = m + 1
		}
	}
	return i > 0 && !ranges[i-1].hi.less(k)
}
