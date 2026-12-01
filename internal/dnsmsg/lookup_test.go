// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"math/rand"
	"strings"
	"testing"

	"golang.org/x/net/idna"
)

// u builds a string from code points, keeping this file ASCII-only.
func u(parts ...any) string {
	var b strings.Builder
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			b.WriteString(v)
		case int:
			b.WriteRune(rune(v))
		}
	}
	return b.String()
}

// checkLookupASCII asserts LookupASCII matches idna.Lookup.ToASCII exactly.
func checkLookupASCII(t testing.TB, name string) {
	t.Helper()
	want, err := idna.Lookup.ToASCII(name)
	got, ok := LookupASCII(name)
	if ok != (err == nil) || (ok && got != want) {
		t.Fatalf("LookupASCII(%q) = (%q, %v), idna.Lookup.ToASCII = (%q, %v)", name, got, ok, want, err)
	}
}

func lookupEdgeCases() []string {
	return []string{
		"", ".", "..", "a..b", "example.com", "EXAMPLE.Com", "Example.COM.",
		"-a.b", "a-.b", "a--b.c", "a-b-c.d", "0.1.2.3", "123", "-", "--",
		"xn--bcher-kva.example", "XN--BCHER-KVA.EXAMPLE", "Xn--bcher-kva", "xN--x",
		"xn--zz.example", "xn--", "xn-", "xn", "axn--b.c", "x-n--b.c", "zc--9c", "ab--", "a---b", "ab-c--d",
		"_dns.resolver.arpa", "under_score.example", "a b", "a\tb", "a*b", "*.example",
		"a\x00b", "a\x7fb", "a/b", "a@b", strings.Repeat("a", 63), strings.Repeat("a", 64),
		strings.Repeat("ab.", 90), strings.Repeat("A", 300),
		u("b", 0xfc, "cher.example"), u("B", 0xdc, "CHER.example"), u("ban", 0x212a, ".com"),
		u("wik", 0x130, ".com"), u(0x4f8b, 0x5b50, ".", 0x6d4b, 0x8bd5), u("a", 0x200d, "b"),
	}
}

func TestLookupASCII_MatchesIDNA(t *testing.T) {
	for _, s := range lookupEdgeCases() {
		checkLookupASCII(t, s)
	}
	r := rand.New(rand.NewSource(42))
	alphabet := []rune("abcxnXNZ09-_.*@ \t/\\")
	alphabet = append(alphabet, 0, 0x7f, 0xfc, 0xdc, 0x212a, 0x130, 0x200d, 0x4f8b)
	for i := 0; i < 500000; i++ {
		var b strings.Builder
		for j := r.Intn(24); j > 0; j-- {
			b.WriteRune(alphabet[r.Intn(len(alphabet))])
		}
		checkLookupASCII(t, b.String())
	}
}

func FuzzLookupASCII(f *testing.F) {
	for _, s := range lookupEdgeCases() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		checkLookupASCII(t, name)
	})
}

func BenchmarkLookupASCII(b *testing.B) {
	for _, name := range []string{"www.example.com", "XN--BCHER-KVA.example", u("b", 0xfc, "cher.example")} {
		b.Run("fast/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				LookupASCII(name)
			}
		})
		b.Run("idna/"+name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				idna.Lookup.ToASCII(name)
			}
		})
	}
}
