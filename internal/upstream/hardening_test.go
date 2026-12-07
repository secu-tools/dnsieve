// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
)

// TestResolve_RejectsMismatchedQuestion pins RFC 5452 s9.1: a reply whose
// question differs from the query is not an answer to it. Accepting it would
// cache the other name's data under this query's key.
func TestResolve_RejectsMismatchedQuestion(t *testing.T) {
	query := makeQuery("bank.example.com", dns.TypeA)
	other := makeNormalResp(makeQuery("evil.example.com", dns.TypeA))
	wrongType := makeNormalResp(makeQuery("bank.example.com", dns.TypeAAAA))

	for name, resp := range map[string]*dns.Msg{"other name": other, "other type": wrongType} {
		t.Run(name, func(t *testing.T) {
			r := newTestResolverWithClients([]Client{&mockClient{name: "u", response: resp}})
			result := r.Resolve(context.Background(), query)
			if result.BestResponse != nil {
				t.Fatalf("mismatched reply must not be selected, got answer for %s",
					result.BestResponse.Question[0].Header().Name)
			}
			if result.Cacheable {
				t.Error("mismatched reply must not be cacheable")
			}
			if res := result.Results[0]; res == nil || !errors.Is(res.Err, errQuestionMismatch) {
				t.Errorf("expected errQuestionMismatch, got %+v", res)
			}
		})
	}
}

// TestResolve_AcceptsQuestionInOtherCase verifies that name comparison is
// case-insensitive (RFC 4343): an upstream may echo the name in another case.
func TestResolve_AcceptsQuestionInOtherCase(t *testing.T) {
	query := makeQuery("Example.COM", dns.TypeA)
	resp := makeNormalResp(makeQuery("example.com", dns.TypeA))
	r := newTestResolverWithClients([]Client{&mockClient{name: "u", response: resp}})
	if result := r.Resolve(context.Background(), query); result.BestResponse == nil {
		t.Fatal("a reply that differs only in letter case must be accepted")
	}
}

// fixedReplyClient returns the same reply for every query, without echoing
// the query's question, and records the last query it received.
type fixedReplyClient struct {
	mu   sync.Mutex
	resp *dns.Msg
	last *dns.Msg
}

func (c *fixedReplyClient) Query(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
	c.mu.Lock()
	c.last = m
	c.mu.Unlock()
	r := c.resp.Copy()
	r.ID = m.ID
	return r, nil
}
func (c *fixedReplyClient) String() string { return "https://wl.example/dns-query" }
func (c *fixedReplyClient) Close()         {}

func TestWhitelistQuery_RejectsMismatchedQuestion(t *testing.T) {
	cfg := &config.WhitelistConfig{Enabled: true}
	client := &fixedReplyClient{resp: makeNormalResp(makeQuery("evil.example.com", dns.TypeA))}
	wl := NewWhitelistResolverFromClient(client, cfg, makeTestDomainList(t, []string{"bank.example.com"}))

	if _, err := wl.Query(context.Background(), makeQuery("bank.example.com", dns.TypeA)); !errors.Is(err, errQuestionMismatch) {
		t.Fatalf("expected errQuestionMismatch, got %v", err)
	}
}

// cookieEchoClient answers like an RFC 7873 server: it echoes the client
// cookie from the query and appends a fixed server cookie.
type cookieEchoClient struct {
	fixedReplyClient
	serverCookie string
}

func (c *cookieEchoClient) Query(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
	c.mu.Lock()
	c.last = m
	c.mu.Unlock()
	r := makeNormalResp(m)
	r.ID = m.ID
	for _, rr := range m.Pseudo {
		if ck, ok := rr.(*dns.COOKIE); ok && len(ck.Cookie) >= 16 {
			r.Pseudo = append(r.Pseudo, &dns.COOKIE{Cookie: ck.Cookie[:16] + c.serverCookie})
		}
	}
	return r, nil
}

// TestWhitelistQuery_LearnsServerCookie pins that in reoriginate mode the
// whitelist resolver records the upstream's server cookie and sends it on the
// next query, as the main fan-out does. Before, the option was stripped
// before it was recorded, so every whitelist query carried a client-only
// cookie.
func TestWhitelistQuery_LearnsServerCookie(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Privacy.Cookies.Mode = "reoriginate"
	cfg.Whitelist.Enabled = true

	const server = "00112233445566778899aabbccddeeff" // 16-byte server cookie
	client := &cookieEchoClient{serverCookie: server}
	wl := NewWhitelistResolverFromClient(client, &cfg.Whitelist, makeTestDomainList(t, []string{"example.com"}))
	wl.edns = edns.NewMiddleware(cfg)

	resp, err := wl.Query(context.Background(), makeQuery("example.com", dns.TypeA))
	if err != nil {
		t.Fatalf("first query: %v", err)
	}
	for _, rr := range resp.Pseudo {
		if _, ok := rr.(*dns.COOKIE); ok {
			t.Error("the upstream cookie must still be stripped from the client's answer")
		}
	}

	if _, err := wl.Query(context.Background(), makeQuery("example.com", dns.TypeA)); err != nil {
		t.Fatalf("second query: %v", err)
	}
	var sent string
	for _, rr := range client.last.Pseudo {
		if ck, ok := rr.(*dns.COOKIE); ok {
			sent = ck.Cookie
		}
	}
	if len(sent) != 16+len(server) || sent[16:] != server {
		t.Errorf("second query cookie = %q, want the 16-hex client cookie followed by server cookie %q", sent, server)
	}
}

// TestUpstreamTLSConfig_DefaultPolicy pins that a client starts with the
// modern profile: TLS 1.3 only, offering the post-quantum hybrids.
func TestUpstreamTLSConfig_DefaultPolicy(t *testing.T) {
	cfg, _ := newUpstreamTLSConfig("dns.example:853", "dns.example", TLSOptions{}, nil)
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions %x-%x, want TLS 1.3 only", cfg.MinVersion, cfg.MaxVersion)
	}
	for _, id := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		if !slices.Contains(cfg.CurvePreferences, id) {
			t.Errorf("CurvePreferences %v lacks %v", cfg.CurvePreferences, id)
		}
	}
	if cfg.ClientSessionCache == nil || cfg.VerifyConnection == nil || cfg.ServerName != "dns.example" || cfg.InsecureSkipVerify {
		t.Errorf("base settings lost: %+v", cfg)
	}
}

// subnetSeenClient records the ECS subnet of the last query it received.
type subnetSeenClient struct {
	mu   sync.Mutex
	seen string
}

func (c *subnetSeenClient) String() string { return "ecs-capture" }
func (c *subnetSeenClient) Close()         {}
func (c *subnetSeenClient) Query(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
	c.mu.Lock()
	c.seen = ""
	for _, rr := range m.Pseudo {
		if s, ok := rr.(*dns.SUBNET); ok {
			c.seen = s.Address.String()
		}
	}
	c.mu.Unlock()
	return makeNormalResp(m), nil
}

// TestResolve_ForwardModeDropsNonPublicECS pins, through the real fan-out
// with the EDNS middleware, that "forward" mode passes a public client subnet
// to the upstream and never a private one.
func TestResolve_ForwardModeDropsNonPublicECS(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Privacy.ECS.Mode = "forward"
	up := &subnetSeenClient{}
	r := newTestResolverWithClients([]Client{up})
	r.edns = edns.NewMiddleware(cfg)

	for addr, want := range map[string]string{"8.8.4.0": "8.8.4.0", "192.168.1.0": "", "203.0.113.0": ""} {
		q := makeQuery("geo.example.com", dns.TypeA)
		q.UDPSize = 1232
		q.Pseudo = append(q.Pseudo, &dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr(addr)})
		if res := r.Resolve(context.Background(), q); res.BestResponse == nil {
			t.Fatalf("%s: no response", addr)
		}
		up.mu.Lock()
		got := up.seen
		up.mu.Unlock()
		if got != want {
			t.Errorf("client subnet %s: upstream saw %q, want %q", addr, got, want)
		}
	}
}

// TestResolve_ErrorRcodesTreatedLikeServfail pins that FORMERR and NOTIMP
// from an upstream are handled like SERVFAIL: never chosen over another
// upstream's answer, never cacheable, and nothing selected when every upstream
// fails. Before, a FORMERR/NOTIMP from the highest-priority upstream beat a
// good answer from the next one and was cached for every client.
func TestResolve_ErrorRcodesTreatedLikeServfail(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	for _, rc := range []uint16{dns.RcodeFormatError, dns.RcodeNotImplemented, dns.RcodeServerFailure} {
		// Each mock packs its reply in place, so no two may share one.
		newBad := func() *dns.Msg {
			m := dnsmsg.NewReply(query)
			m.Rcode = rc
			return m
		}
		name := dns.RcodeToString[rc]

		for _, order := range [][]*dns.Msg{{newBad(), makeNormalResp(query)}, {makeNormalResp(query), newBad()}} {
			clients := []Client{&mockClient{name: "u0", response: order[0]}, &mockClient{name: "u1", response: order[1]}}
			res := newTestResolverWithClients(clients).Resolve(context.Background(), query)
			if res.BestResponse == nil || res.BestResponse.Rcode != dns.RcodeSuccess {
				t.Errorf("%s with a good answer from the other upstream: client must get the good answer", name)
			}
			if res.Cacheable {
				t.Errorf("%s: not every upstream answered, so the result must not be cacheable", name)
			}
		}

		clients := []Client{&mockClient{name: "u0", response: newBad()}, &mockClient{name: "u1", response: newBad()}}
		res := newTestResolverWithClients(clients).Resolve(context.Background(), query)
		if res.BestResponse != nil || res.Cacheable {
			t.Errorf("all upstreams %s: want no response (the server answers SERVFAIL) and not cacheable", name)
		}
	}
}
