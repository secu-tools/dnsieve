// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/domainlist"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// IDN test names. "b\u00fccher" is "bucher" with U+00FC; its IDNA2008
// A-label is "xn--bcher-kva".
const (
	idnUnicode = "b\u00fccher.example."
	idnUpper   = "B\u00dcCHER.example." // U+00DC: uppercase of U+00FC
	idnALabel  = "xn--bcher-kva.example."
)

// wireRoundTrip packs and unpacks q so the test sees exactly what the
// listeners hand to HandleQuery.
func wireRoundTrip(t *testing.T, q *dns.Msg) *dns.Msg {
	t.Helper()
	if err := q.Pack(); err != nil {
		t.Fatalf("pack %s: %v", q.Question[0].Header().Name, err)
	}
	m := new(dns.Msg)
	m.Data = append([]byte(nil), q.Data...)
	if err := m.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return m
}

// TestIDN_BlacklistMatchesEveryForm pins that a list entry written in Unicode
// blocks the name however a client spells it on the wire: as the A-label
// (what IDNA-aware clients send), as the A-label in another ASCII case, or as
// raw UTF-8 (what some non-IDNA clients send), including Unicode uppercase.
// List matching converts names through IDNA (UTS 46 mapping folds Unicode
// case); the ASCII-only folding of RFC 4343 is used for cache keys and wire
// comparisons, where the bytes on the wire are what counts.
func TestIDN_BlacklistMatchesEveryForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bl.list")
	if err := os.WriteFile(path, []byte("b\u00fccher.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	bl := domainlist.NewDomainList("blacklist", domainlist.ModeBlock, []string{path})
	if _, _, _, err := bl.Load(nil); err != nil {
		t.Fatalf("load blacklist: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	resolver := upstream.NewResolverFromClients(nil, time.Second, 10*time.Millisecond, logger)
	h := NewHandler(resolver, nil, bl, cache.New(10, 60, 5, 0), logger, cfg)

	for _, name := range []string{idnALabel, "XN--BCHER-KVA.EXAMPLE.", idnUnicode, idnUpper} {
		q := wireRoundTrip(t, makeQuery(name, dns.TypeA))
		resp := h.HandleQuery(context.Background(), q)
		if len(resp.Answer) != 1 {
			t.Errorf("%q: not blocked (answers=%d rcode=%s)", name, len(resp.Answer), dns.RcodeToString[resp.Rcode])
			continue
		}
		if a, ok := resp.Answer[0].(*dns.A); !ok || !a.Addr.IsUnspecified() {
			t.Errorf("%q: expected the 0.0.0.0 block answer, got %v", name, resp.Answer[0])
		}
		// The reply echoes the question exactly as the client sent it.
		if got := resp.Question[0].Header().Name; got != q.Question[0].Header().Name {
			t.Errorf("%q: question echoed as %q", name, got)
		}
	}
}

// TestIDN_CacheKeyFollowsWireBytes pins how names share cache entries. A-labels
// differing only in ASCII case share one entry (RFC 4343). A raw UTF-8 name is
// a different name on the wire from its A-label (upstreams resolve them
// differently), so the two never share an entry; neither do two UTF-8
// spellings that differ only in Unicode case, since DNS case-insensitivity
// covers ASCII letters only.
func TestIDN_CacheKeyFollowsWireBytes(t *testing.T) {
	c := cache.New(100, 3600, 1, 0)
	put := func(name string) {
		q := makeQuery(name, dns.TypeA)
		c.Put(q, makeNormalResp(q), false, false)
	}
	hit := func(name string) bool {
		e, _ := c.Get(wireRoundTrip(t, makeQuery(name, dns.TypeA)))
		return e != nil
	}

	put(idnALabel)
	if !hit("XN--BCHER-KVA.EXAMPLE.") {
		t.Error("A-label in upper case must hit the lower-case A-label entry")
	}
	if hit(idnUnicode) {
		t.Error("raw UTF-8 name must not share the A-label's entry")
	}

	put(idnUnicode)
	if !hit(idnUnicode) {
		t.Error("raw UTF-8 name must hit its own entry")
	}
	if hit(idnUpper) {
		t.Error("UTF-8 names differing only in Unicode case are distinct wire names")
	}
}

// TestIDN_UpstreamReplyQuestionMatch pins that the RFC 5452 question check
// accepts an upstream that echoes an A-label in another ASCII case, and
// rejects a reply whose name differs only by Unicode case.
func TestIDN_UpstreamReplyQuestionMatch(t *testing.T) {
	q := makeQuery("XN--BCHER-KVA.example.", dns.TypeA)
	if !dnsmsg.MatchesQuestion(q, makeNormalResp(makeQuery(idnALabel, dns.TypeA))) {
		t.Error("A-label echoed in lower case must be accepted")
	}
	if dnsmsg.MatchesQuestion(makeQuery(idnUnicode, dns.TypeA), makeNormalResp(makeQuery(idnUpper, dns.TypeA))) {
		t.Error("a reply for a Unicode-case variant is a different name and must be rejected")
	}
}
