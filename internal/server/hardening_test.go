// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/domainlist"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// countingClient wraps mockUpstreamClient and counts the queries it receives.
type countingClient struct {
	mockUpstreamClient
	calls atomic.Int32
}

func (c *countingClient) Query(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	c.calls.Add(1)
	return c.mockUpstreamClient.Query(ctx, m)
}

// TestHandleQuery_NonQueryOpcodeIsNotImplemented pins that only standard
// queries are proxied. A NOTIFY or UPDATE passed upstream draws REFUSED, which
// counts as a block signal, so one client could get any name cached as
// blocked for blocked_ttl for everyone.
func TestHandleQuery_NonQueryOpcodeIsNotImplemented(t *testing.T) {
	for _, op := range []uint8{dns.OpcodeIQuery, dns.OpcodeStatus, dns.OpcodeNotify, dns.OpcodeUpdate} {
		t.Run(dns.OpcodeToString[op], func(t *testing.T) {
			q := makeQuery("victim.example.com", dns.TypeA)
			q.Opcode = op
			client := &countingClient{mockUpstreamClient: mockUpstreamClient{name: "u", response: makeBlockedResp(q)}}

			cfg := config.DefaultConfig()
			cfg.Cache.Enabled = true
			logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
			c := cache.New(100, 3600, 5, 0)
			resolver := upstream.NewResolverFromClients([]upstream.Client{client}, time.Second, logger)
			h := NewHandler(resolver, nil, nil, c, logger, cfg)

			resp := h.HandleQuery(context.Background(), q)
			if resp.Rcode != dns.RcodeNotImplemented {
				t.Errorf("rcode = %s, want NOTIMP", dns.RcodeToString[resp.Rcode])
			}
			if resp.Opcode != op || !resp.Response || resp.ID != q.ID {
				t.Errorf("reply header: opcode=%d QR=%v ID=%d", resp.Opcode, resp.Response, resp.ID)
			}
			if n := client.calls.Load(); n != 0 {
				t.Errorf("upstream was queried %d times, want 0", n)
			}
			if c.Len() != 0 {
				t.Errorf("nothing may be cached for a rejected opcode, cache holds %d", c.Len())
			}
		})
	}
}

// nsidCount returns the NSID options in msg and their values.
func nsidCount(msg *dns.Msg) (int, []string) {
	var vals []string
	for _, rr := range msg.Pseudo {
		if n, ok := rr.(*dns.NSID); ok {
			vals = append(vals, n.Nsid)
		}
	}
	return len(vals), vals
}

// TestNSIDSubstitute_NotBakedIntoCache pins that the proxy's NSID answers
// only the client that asked for it. It used to be added before cache.Put,
// so clients that never asked got it from cache and clients that did got
// two options.
func TestNSIDSubstitute_NotBakedIntoCache(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Privacy.NSID.Mode = "substitute"
	cfg.Privacy.NSID.Value = "dnsieve-test"
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")

	withNSID := func() *dns.Msg {
		q := makeQuery("nsid.example.com", dns.TypeA)
		q.UDPSize = 4096
		q.Pseudo = append(q.Pseudo, &dns.NSID{})
		return q
	}
	client := &mockUpstreamClient{name: "u", response: makeNormalResp(makeQuery("nsid.example.com", dns.TypeA))}
	resolver := upstream.NewResolverFromClients([]upstream.Client{client}, time.Second, logger)
	c := cache.New(100, 3600, 5, 0)
	h := NewHandler(resolver, nil, nil, c, logger, cfg)

	want := hex.EncodeToString([]byte("dnsieve-test"))
	if n, vals := nsidCount(h.HandleQuery(context.Background(), withNSID())); n != 1 || vals[0] != want {
		t.Fatalf("upstream path: NSID options = %v, want exactly [%s]", vals, want)
	}
	if c.Len() != 1 {
		t.Fatalf("precondition: answer should be cached, cache holds %d", c.Len())
	}
	plain := makeQuery("nsid.example.com", dns.TypeA)
	plain.UDPSize = 4096
	if n, vals := nsidCount(h.HandleQuery(context.Background(), plain)); n != 0 {
		t.Errorf("cache hit for a client that did not ask for NSID carries %v", vals)
	}
	if n, vals := nsidCount(h.HandleQuery(context.Background(), withNSID())); n != 1 || vals[0] != want {
		t.Errorf("cache hit for a client that asked: NSID options = %v, want exactly [%s]", vals, want)
	}
}

// TestNSIDSubstitute_OnUpstreamBlockedReply pins that the substitution also
// runs on the upstream-blocked return path, like every other one.
func TestNSIDSubstitute_OnUpstreamBlockedReply(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false
	cfg.Privacy.NSID.Mode = "substitute"
	cfg.Privacy.NSID.Value = "dnsieve-test"
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")

	q := makeQuery("blocked.example.com", dns.TypeA)
	q.UDPSize = 4096
	q.Pseudo = append(q.Pseudo, &dns.NSID{})
	client := &mockUpstreamClient{name: "u", response: makeBlockedResp(q)}
	resolver := upstream.NewResolverFromClients([]upstream.Client{client}, time.Second, logger)
	h := NewHandler(resolver, nil, nil, cache.New(10, 60, 5, 0), logger, cfg)

	resp := h.HandleQuery(context.Background(), q)
	if n, vals := nsidCount(resp); n != 1 || vals[0] != hex.EncodeToString([]byte("dnsieve-test")) {
		t.Errorf("blocked reply NSID options = %v, want the proxy's", vals)
	}
}

// cookieClient answers with the query's client cookie and a server cookie.
type cookieClient struct{ mockUpstreamClient }

func (c *cookieClient) Query(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	resp, err := c.mockUpstreamClient.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	resp = resp.Copy()
	for _, rr := range q.Pseudo {
		if sent, ok := rr.(*dns.COOKIE); ok {
			resp.Pseudo = append(resp.Pseudo, &dns.COOKIE{Cookie: sent.Cookie[:16] + "8899aabbccddeeff"})
		}
	}
	return resp, nil
}

// TestMakeRefreshFunc_SanitizesUpstreamOptions pins that a background refresh
// stores what a live answer would: hop-by-hop options (cookie, padding,
// keepalive) and policy-stripped NSID never reach the cache.
func TestMakeRefreshFunc_SanitizesUpstreamOptions(t *testing.T) {
	q := makeQuery("refresh.example.com", dns.TypeA)
	up := makeNormalResp(q)
	up.UDPSize = 1232
	up.Pseudo = append(up.Pseudo,
		&dns.PADDING{Padding: "0000"},
		&dns.TCPKEEPALIVE{Timeout: 100},
		&dns.NSID{Nsid: "6162"},
	)

	cfg := config.DefaultConfig() // NSID mode "strip"
	cfg.Cache.Enabled = true
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	resolver := upstream.NewResolverFromClients([]upstream.Client{&cookieClient{mockUpstreamClient{name: "u", response: up}}}, time.Second, logger)
	c := cache.New(100, 3600, 5, 0)

	makeRefreshFunc(resolver, nil, c, cfg, logger, 2*time.Second)(q)

	entry, _ := c.Get(q)
	if entry == nil {
		t.Fatal("refresh should have cached the answer")
	}
	resp := cache.MakeCachedResponse(q, entry)
	for _, rr := range resp.Pseudo {
		switch rr.(type) {
		case *dns.COOKIE, *dns.PADDING, *dns.TCPKEEPALIVE, *dns.NSID:
			t.Errorf("refreshed entry kept upstream option %T", rr)
		}
	}
}

// newTestWhitelistResolver returns a whitelist resolver whose upstream always
// answers resp, with entries on the list.
func newTestWhitelistResolver(t *testing.T, cfg *config.Config, resp *dns.Msg, entries []string) *upstream.WhitelistResolver {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wl.list")
	if err := os.WriteFile(path, []byte(strings.Join(entries, "\n")+"\n"), 0644); err != nil {
		t.Fatalf("write whitelist: %v", err)
	}
	dl := domainlist.NewDomainList("whitelist", domainlist.ModeAllow, []string{path})
	if _, _, _, err := dl.Load(nil); err != nil {
		t.Fatalf("load whitelist: %v", err)
	}
	return upstream.NewWhitelistResolverFromClient(&wlStubClient{resp: resp}, &cfg.Whitelist, dl)
}

// TestMakeRefreshFunc_WhitelistDoesNotCacheServerFailure pins that a
// whitelist refresh that gets SERVFAIL leaves the existing entry alone, as
// the live whitelist path does, instead of replacing a good answer with a
// transient failure.
func TestMakeRefreshFunc_WhitelistDoesNotCacheServerFailure(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Whitelist.Enabled = true
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")

	q := makeQuery("allowed.example.com", dns.TypeA)
	c := cache.New(100, 3600, 5, 0)
	c.Put(q, makeNormalResp(q), false, true)

	sf := dnsmsg.NewReply(q)
	sf.Rcode = dns.RcodeServerFailure
	wl := newTestWhitelistResolver(t, cfg, sf, []string{"allowed.example.com"})
	resolver := upstream.NewResolverFromClients(nil, time.Second, logger)

	makeRefreshFunc(resolver, wl, c, cfg, logger, 2*time.Second)(q)

	entry, _ := c.Get(q)
	if entry == nil {
		t.Fatal("the existing entry must survive a failed refresh")
	}
	if got := cache.MakeCachedResponse(q, entry); got.Rcode != dns.RcodeSuccess {
		t.Errorf("cached rcode = %s, want the original NOERROR", dns.RcodeToString[got.Rcode])
	}
}

// TestBuildClientInfo_EDNSFromWire pins that the JSON request info reflects
// the client's EDNS state for a query read off the wire. It used to look for
// a *dns.OPT in Pseudo, which Unpack never leaves there, so every query was
// logged as non-EDNS.
func TestBuildClientInfo_EDNSFromWire(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	q.UDPSize = 1232
	q.Security = true
	q.Pseudo = append(q.Pseudo, &dns.PADDING{Padding: ""})
	if err := q.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	wire := new(dns.Msg)
	wire.Data = q.Data
	if err := wire.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}

	ci := buildClientInfo(wire, nil)
	if ci.EDNS == nil || !ci.EDNS.Present || ci.EDNS.UDPSize != 1232 || !ci.EDNS.PaddingRequested || !ci.DOBit {
		t.Errorf("EDNS info = %+v, DOBit=%v; want present, 1232, padding, DO", ci.EDNS, ci.DOBit)
	}

	ci = buildClientInfo(makeQuery("example.com", dns.TypeA), nil)
	if ci.EDNS == nil || ci.EDNS.Present || ci.DOBit {
		t.Errorf("non-EDNS query: EDNS info = %+v, DOBit=%v; want absent", ci.EDNS, ci.DOBit)
	}
}

// TestBuildQueryFromJSONParams_DOFlag pins that the JSON API ?do=1 parameter
// produces a query with an OPT record carrying DO=1.
func TestBuildQueryFromJSONParams_DOFlag(t *testing.T) {
	for _, tc := range []struct {
		url    string
		wantDO bool
	}{
		{"/dns-query?name=example.com&type=A&do=1", true},
		{"/dns-query?name=example.com&type=A&do=true", true},
		{"/dns-query?name=example.com&type=A", false},
	} {
		wireQ, status, msg := bare(buildQueryFromJSONParams(httptest.NewRequest("GET", tc.url, nil).URL.Query()))
		if status != 200 {
			t.Fatalf("%s: status %d (%s)", tc.url, status, msg)
		}
		q := new(dns.Msg)
		dnsmsg.SetWire(q, wireQ)
		if err := q.Unpack(); err != nil {
			t.Fatalf("%s: unpack: %v", tc.url, err)
		}
		if q.Security != tc.wantDO || (tc.wantDO && q.UDPSize != 4096) {
			t.Errorf("%s: DO=%v UDPSize=%d, want DO=%v", tc.url, q.Security, q.UDPSize, tc.wantDO)
		}
	}
}

// TestListenerTLSConfig_DefaultPolicy pins that the listeners start with the
// legacy profile: TLS 1.2 (strong ECDHE AEAD suites only) and 1.3, offering
// the post-quantum hybrids. RFC 9325 s3.1.1: implementations MUST support
// TLS 1.2, and many clients still lack TLS 1.3.
func TestListenerTLSConfig_DefaultPolicy(t *testing.T) {
	cert := testutil.SelfSignedCert(t)
	cfg := config.DefaultConfig()
	cfg.Downstream.TLS.CertBase64, cfg.Downstream.TLS.KeyBase64 = cert.CertB64, cert.KeyB64
	for name, s := range map[string]tlspolicy.Settings{"DoT": cfg.DoTTLS(), "DoH": cfg.DoHTLS()} {
		tc, err := listenerTLSConfig(cfg, s, name, name == "DoH", nil)
		if err != nil {
			t.Fatalf("%s: listenerTLSConfig: %v", name, err)
		}
		if tc.MinVersion != tls.VersionTLS12 || tc.MaxVersion != tls.VersionTLS13 || !slices.Contains(tc.CurvePreferences, tls.X25519MLKEM768) {
			t.Errorf("%s: MinVersion=%x MaxVersion=%x CurvePreferences=%v, want TLS 1.2-1.3 with the post-quantum hybrids", name, tc.MinVersion, tc.MaxVersion, tc.CurvePreferences)
		}
		for _, id := range tc.CipherSuites {
			if name := tls.CipherSuiteName(id); !strings.HasPrefix(name, "TLS_ECDHE_") || !(strings.Contains(name, "GCM") || strings.Contains(name, "CHACHA20")) {
				t.Errorf("weak TLS 1.2 suite allowed by default: %s", name)
			}
		}
	}
}

// TestHandleQuery_EDNSVersionAboveZeroIsBADVERS pins RFC 6891 s6.1.3: an EDNS
// version above 0 gets BADVERS without contacting an upstream.
func TestHandleQuery_EDNSVersionAboveZeroIsBADVERS(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	q.UDPSize = 1232
	q.Version = 1
	client := &countingClient{mockUpstreamClient: mockUpstreamClient{name: "u", response: makeNormalResp(q)}}
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	resolver := upstream.NewResolverFromClients([]upstream.Client{client}, time.Second, logger)
	h := NewHandler(resolver, nil, nil, cache.New(10, 60, 5, 0), logger, config.DefaultConfig())

	resp := h.HandleQuery(context.Background(), q)
	h.prepareClientResponse(q, resp, edns.TransportUDP)
	if resp.Rcode != dns.RcodeBadVers {
		t.Fatalf("rcode = %s, want BADVERS", dns.RcodeToString[resp.Rcode])
	}
	if n := client.calls.Load(); n != 0 {
		t.Errorf("upstream queried %d times, want 0", n)
	}
	// BADVERS is an extended rcode: it needs an OPT record, of version 0.
	if err := resp.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	got := new(dns.Msg)
	got.Data = resp.Data
	if err := got.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if got.Rcode != dns.RcodeBadVers || got.UDPSize == 0 || got.Version != 0 {
		t.Errorf("wire reply: rcode=%s udp=%d version=%d, want BADVERS in an OPT of version 0",
			dns.RcodeToString[got.Rcode], got.UDPSize, got.Version)
	}
}

// TestDoH_AppliesListenerRequestChecks pins that the DoH listener makes the
// request checks the plain and DoT listeners make (acceptMsg, rejectQuery).
func TestDoH_AppliesListenerRequestChecks(t *testing.T) {
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	q := makeQuery("example.com", dns.TypeA)
	client := &countingClient{mockUpstreamClient: mockUpstreamClient{name: "u", response: makeNormalResp(q)}}
	resolver := upstream.NewResolverFromClients([]upstream.Client{client}, time.Second, logger)
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false
	h := NewHandler(resolver, nil, nil, cache.New(10, 60, 5, 0), logger, cfg)

	post := func(m *dns.Msg) (int, *dns.Msg) {
		if err := m.Pack(); err != nil {
			t.Fatalf("pack: %v", err)
		}
		req := httptest.NewRequest("POST", "/dns-query", strings.NewReader(string(dnsmsg.Wire(m))))
		req.Header.Set("Content-Type", "application/dns-message")
		rec := httptest.NewRecorder()
		dohHandler(rec, req, h, logger)
		if rec.Code != 200 {
			return rec.Code, nil
		}
		r := new(dns.Msg)
		dnsmsg.SetWire(r, rec.Body.Bytes())
		if err := r.Unpack(); err != nil {
			t.Fatalf("unpack reply: %v", err)
		}
		return rec.Code, r
	}

	notQuery := makeQuery("example.com", dns.TypeA)
	notQuery.Response = true
	if code, _ := post(notQuery); code != 400 {
		t.Errorf("QR=1 message: HTTP %d, want 400", code)
	}

	v1 := makeQuery("example.com", dns.TypeA)
	v1.UDPSize = 1232
	v1.Version = 1
	if _, r := post(v1); r == nil || r.Rcode != dns.RcodeBadVers {
		t.Errorf("EDNS version 1: want BADVERS, got %v", r)
	}

	if _, r := post(makeQuery("example.com", dns.TypeA)); r == nil || r.Rcode != dns.RcodeSuccess {
		t.Errorf("a normal query must still be answered, got %v", r)
	}
	if n := client.calls.Load(); n != 1 {
		t.Errorf("upstream queried %d times, want 1 (only the normal query)", n)
	}

	// A query for RRSIG is a well-formed query (no RFC makes it FORMERR): it
	// is resolved, on DoH as on the plain and DoT listeners.
	if _, r := post(makeQuery("example.com", dns.TypeRRSIG)); r == nil || r.Rcode == dns.RcodeFormatError {
		t.Errorf("RRSIG query: want it resolved, got %v", r)
	}
	if n := client.calls.Load(); n != 2 {
		t.Errorf("RRSIG query: upstream queried %d times in all, want 2", n)
	}
}

// ecsEchoClient answers with an A record derived from the query's ECS subnet
// and echoes the subnet, like an ECS-aware upstream.
type ecsEchoClient struct{ calls atomic.Int32 }

func (c *ecsEchoClient) String() string { return "ecs-upstream" }
func (c *ecsEchoClient) Close()         {}
func (c *ecsEchoClient) Query(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
	c.calls.Add(1)
	r := dnsmsg.NewReply(m)
	last := byte(1)
	for _, rr := range m.Pseudo {
		if s, ok := rr.(*dns.SUBNET); ok {
			last = s.Address.As4()[2]
			r.UDPSize = 1232
			r.Pseudo = append(r.Pseudo, &dns.SUBNET{Family: s.Family, Netmask: s.Netmask, Scope: s.Netmask, Address: s.Address})
		}
	}
	r.Answer = append(r.Answer, &dns.A{
		Hdr: dns.Header{Name: m.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.AddrFrom4([4]byte{198, 51, 100, last})},
	})
	return r, nil
}

// TestECSForward_CachedPerSubnet pins RFC 7871 s7.3 caching in "forward"
// mode: an answer tailored to one client's subnet, with that subnet in it, is
// never served to a client with another subnet or none.
func TestECSForward_CachedPerSubnet(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Privacy.ECS.Mode = "forward"
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	up := &ecsEchoClient{}
	h, _ := buildTestHandler(cfg, nil, logger, []upstream.Client{up}, nil)

	withECS := func(addr string) *dns.Msg {
		q := makeQuery("geo.example.com", dns.TypeA)
		q.UDPSize = 1232
		q.Pseudo = append(q.Pseudo, &dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr(addr)})
		return q
	}
	answer := func(q *dns.Msg) (string, string) {
		r := h.HandleQuery(context.Background(), q)
		subnet := ""
		for _, rr := range r.Pseudo {
			if s, ok := rr.(*dns.SUBNET); ok {
				subnet = s.Address.String()
			}
		}
		return r.Answer[0].(*dns.A).Addr.String(), subnet
	}

	if ip, sn := answer(withECS("8.8.4.0")); ip != "198.51.100.4" || sn != "8.8.4.0" {
		t.Fatalf("client A: %s subnet %q", ip, sn)
	}
	if ip, sn := answer(withECS("1.2.3.0")); ip != "198.51.100.3" || sn != "1.2.3.0" {
		t.Errorf("client B got %s with subnet %q, want its own answer, not client A's", ip, sn)
	}
	if ip, sn := answer(makeQuery("geo.example.com", dns.TypeA)); ip != "198.51.100.1" || sn != "" {
		t.Errorf("client without ECS got %s with subnet %q, want the untailored answer", ip, sn)
	}
	calls := up.calls.Load()
	if ip, _ := answer(withECS("8.8.4.0")); ip != "198.51.100.4" {
		t.Errorf("same /24 as client A: got %s", ip)
	}
	if up.calls.Load() != calls {
		t.Error("a query from the same subnet must be served from cache")
	}
	// Address bits past the prefix make the option malformed (RFC 7871 s6):
	// FORMERR, never an answer for some other subnet.
	if r := h.HandleQuery(context.Background(), withECS("8.8.4.99")); r.Rcode != dns.RcodeFormatError || len(r.Answer) != 0 {
		t.Errorf("host bits past /24: want FORMERR, got %s with %d answers", dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	if up.calls.Load() != calls {
		t.Error("a malformed ECS query must not reach an upstream")
	}
}

// TestHandleQuery_UpstreamFORMERRNeverCached pins the end result for clients:
// a FORMERR from the top-priority upstream no longer reaches the client or the
// cache when another upstream answered; when every upstream fails the client
// gets SERVFAIL, and nothing is cached either way.
func TestHandleQuery_UpstreamFORMERRNeverCached(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	// Each mock packs its reply in place, so no two may share one.
	formerr := func() *dns.Msg {
		m := dnsmsg.NewReply(q)
		m.Rcode = dns.RcodeFormatError
		return m
	}
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true

	run := func(responses ...*dns.Msg) (*dns.Msg, int) {
		var clients []upstream.Client
		for i, r := range responses {
			clients = append(clients, &mockUpstreamClient{name: fmt.Sprintf("u%d", i), response: r})
		}
		c := cache.New(100, 3600, 5, 0)
		resolver := upstream.NewResolverFromClients(clients, time.Second, logger)
		h := NewHandler(resolver, nil, nil, c, logger, cfg)
		return h.HandleQuery(context.Background(), makeQuery("example.com", dns.TypeA)), c.Len()
	}

	if resp, cached := run(formerr(), makeNormalResp(q)); resp.Rcode != dns.RcodeSuccess || cached != 0 {
		t.Errorf("FORMERR then a good answer: client got %s, cache holds %d; want NOERROR and 0",
			dns.RcodeToString[resp.Rcode], cached)
	}
	if resp, cached := run(formerr(), formerr()); resp.Rcode != dns.RcodeServerFailure || cached != 0 {
		t.Errorf("all FORMERR: client got %s, cache holds %d; want SERVFAIL and 0",
			dns.RcodeToString[resp.Rcode], cached)
	}
}

// TestWhitelistDoesNotCacheRefused pins that REFUSED from the whitelist
// resolver (which does not filter) is not cached: it is a failure there, not
// a block signal.
func TestWhitelistDoesNotCacheRefused(t *testing.T) {
	q := makeQuery("allowed.example.com", dns.TypeA)
	refused := dnsmsg.NewReply(q)
	refused.Rcode = dns.RcodeRefused
	h, c := newWhitelistTestHandler(t, refused, []string{"allowed.example.com"})
	h.HandleQuery(context.Background(), makeQuery("allowed.example.com", dns.TypeA))
	if c.Len() != 0 {
		t.Errorf("REFUSED from the whitelist resolver was cached (%d entries)", c.Len())
	}
}

// TestECSSubstitute_NeverEchoedToClients pins that in "substitute" mode no
// client sees the operator's configured subnet, whether or not it sent ECS.
func TestECSSubstitute_NeverEchoedToClients(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = true
	cfg.Privacy.ECS.Mode = "substitute"
	cfg.Privacy.ECS.Subnet = "1.2.3.0/24"
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	resolver := upstream.NewResolverFromClients([]upstream.Client{&ecsEchoClient{}}, time.Second, logger)
	h := NewHandler(resolver, nil, nil, cache.New(100, 3600, 5, 0), logger, cfg)

	for _, withECS := range []bool{true, false, true} { // the last one is a cache hit
		q := makeQuery("geo.example.com", dns.TypeA)
		q.UDPSize = 1232
		if withECS {
			q.Pseudo = append(q.Pseudo, &dns.SUBNET{Family: 1, Netmask: 24, Address: netip.MustParseAddr("1.2.3.0")})
		}
		resp := h.HandleQuery(context.Background(), q)
		h.prepareClientResponse(q, resp, edns.TransportUDP)
		for _, rr := range resp.Pseudo {
			if _, ok := rr.(*dns.SUBNET); ok {
				t.Errorf("client (ECS=%v) received an ECS option in substitute mode", withECS)
			}
		}
	}
}

// TestDoHCacheControl_OnlyAnswersAreCacheable pins that HTTP caches may keep
// only what DNSieve's own cache keeps: NOERROR and NXDOMAIN answers.
func TestDoHCacheControl_OnlyAnswersAreCacheable(t *testing.T) {
	for rcode := uint16(0); rcode <= 23; rcode++ {
		resp := dnsmsg.NewReply(makeQuery("example.com", dns.TypeA))
		resp.Rcode = rcode
		rec := httptest.NewRecorder()
		setCacheControl(rec, resp, replyInfo{})
		cc := rec.Header().Get("Cache-Control")
		answer := rcode == dns.RcodeSuccess || rcode == dns.RcodeNameError
		if answer && !strings.HasPrefix(cc, "public, max-age=") {
			t.Errorf("%s: Cache-Control %q, want a max-age", dns.RcodeToString[rcode], cc)
		}
		if !answer && cc != "no-store" {
			t.Errorf("rcode %d (%s): Cache-Control %q, want no-store", rcode, dns.RcodeToString[rcode], cc)
		}
	}
}
