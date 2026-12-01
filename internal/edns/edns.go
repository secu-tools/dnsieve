// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package edns handles EDNS0 option processing for the DNSieve proxy.
// It rebuilds the OPT record from scratch when forwarding queries to
// upstream servers (RFC 6891), handles ECS stripping/substitution
// (RFC 7871), cookie management (RFC 7873), NSID (RFC 5001), TCP
// keepalive (RFC 7828), buffer size limits (RFC 9715), DO bit
// forwarding (RFC 3225), EDE pass-through (RFC 8914), and padding
// (RFC 7830 / RFC 8467).
package edns

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/svcb"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// MaxUDPPayload is the recommended maximum UDP payload size per RFC 9715.
const MaxUDPPayload = 1232

// Middleware processes EDNS0 options on queries and responses according
// to the configured privacy policy.
type Middleware struct {
	cfg     *config.Config
	cookies *cookieStore
}

// NewMiddleware creates an EDNS middleware from config.
func NewMiddleware(cfg *config.Config) *Middleware {
	m := &Middleware{cfg: cfg}
	if cfg.Privacy.Cookies.Mode == "reoriginate" {
		m.cookies = newCookieStore()
	}
	return m
}

// --- Query Processing (client -> proxy -> upstream) ---

// PrepareUpstreamQuery rebuilds the OPT record from scratch for forwarding
// to an upstream server. The client's OPT record is NOT copied.
// Per RFC 6891: proxies should build their own OPT record.
//
// Parameters:
//   - query: the original client query (will not be modified)
//   - upstreamAddr: address of the target upstream (for cookie state)
//   - isTCP: whether the upstream connection uses TCP
//
// Returns a new query message ready to send upstream.
func (m *Middleware) PrepareUpstreamQuery(query *dns.Msg, upstreamAddr string, isTCP bool) *dns.Msg {
	// Build a fresh upstream message instead of query.Copy(). Copy shares the
	// query's Data slice, which for a query read off the wire is a buffer the
	// server took from its receive pool; packing the copy would write into
	// that buffer while the server still owns it. A struct literal starts with
	// nil Data, so Pack allocates memory of its own.
	out := &dns.Msg{Question: query.Question}

	// The header is built here, not copied from the client. The cache stores
	// the answer under name/type/class (plus DO and CD), so any client header
	// bit that changes what the upstream returns would let one client decide
	// what every other client is told: an opcode such as NOTIFY or UPDATE, or
	// RD=0, draws REFUSED (which counts as a block signal, cached for
	// blocked_ttl), a NOTIMP or a cache-only referral.
	//
	// RFC 5452 s9.1: the resolver picks its own transaction ID, so no client
	// chooses the ID an off-path spoofer has to guess. dns.ID is crypto/rand
	// backed. Every path that returns a response to the client restamps it
	// from the client's query.
	out.ID = dns.ID()
	out.Opcode = dns.OpcodeQuery
	// The proxy answers clients as a recursive resolver (RA=1).
	out.RecursionDesired = true
	// CD (RFC 4035 s3.2.2) and AD (RFC 6840 s5.7) carry the client's DNSSEC
	// intent; CD is part of the cache key, so it cannot leak across clients.
	out.CheckingDisabled = query.CheckingDisabled
	out.AuthenticatedData = query.AuthenticatedData

	// The client's Pseudo section (its EDNS0 options) is not copied above; the
	// options below are rebuilt from scratch.

	// Set message-level EDNS flags that the library uses to construct the OPT RR.
	// RFC 9715: advertise 1232 bytes for UDP, max for TCP
	if isTCP {
		out.UDPSize = 65535
	} else {
		out.UDPSize = MaxUDPPayload
	}

	// RFC 3225: always request DNSSEC data from upstream so that validated
	// responses (with AD=1) are returned. Clients that did not set DO=1 will
	// receive the correct AD bit and can verify the chain; any RRSIG records
	// in the response are benign for clients that did not request them.
	out.Security = true

	// RFC 7871: ECS handling
	m.addECSOption(query, out)

	// RFC 7873: Cookie handling
	m.addCookieOption(out, upstreamAddr)

	// RFC 5001: NSID handling
	m.addNSIDOption(query, out)

	// RFC 7828: TCP keepalive
	if isTCP {
		m.addKeepaliveOption(out, true)
	}

	// RFC 7830/8467: add block-length padding to encrypted upstream queries
	// when enabled. Padding MUST NOT be added to UDP upstreams (RFC 7830 s3.1).
	if isTCP && m.cfg.Privacy.Padding.UpstreamPadding {
		addPadding(out, upstreamPaddingBlock)
	}

	return out
}

// ProcessUpstreamResponse filters the EDNS0 options of an upstream response
// before it is returned to the client: hop-by-hop options (cookies, padding,
// keepalive) are dropped and NSID/ECS follow the privacy policy. Cookie state
// is recorded separately by ProcessResponseCookieOnly.
//
// The response is modified in-place.
func (m *Middleware) ProcessUpstreamResponse(resp *dns.Msg) {
	if resp == nil {
		return
	}

	// Process each EDNS0 option in the response
	var kept []dns.RR
	for _, rr := range resp.Pseudo {
		switch o := rr.(type) {
		case *dns.COOKIE:
			// Strip cookies from the response sent to clients. Per-upstream
			// cookie state is updated at the resolver layer via
			// ProcessResponseCookieOnly, which uses the correct upstream address.
			continue
		case *dns.PADDING:
			// RFC 7830: strip upstream padding; the proxy manages its own
			// padding for client responses independently.
			continue
		case *dns.NSID:
			// "strip": never pass it on. "substitute": the upstream was not
			// asked for NSID, and HandleNSIDSubstitute adds the proxy's own
			// option only for clients that request it; keeping an unsolicited
			// upstream one would give those clients two. "forward": keep.
			if m.cfg.Privacy.NSID.Mode != "forward" {
				continue
			}
			kept = append(kept, o)
		case *dns.SUBNET:
			// The echoed option describes the subnet that was sent upstream.
			// Only "forward" sends the client's own; in "substitute" mode it
			// is the operator's configured subnet, which no client asked
			// about, and in "strip" mode none was sent.
			if m.cfg.Privacy.ECS.Mode != "forward" {
				continue
			}
			kept = append(kept, o)
		case *dns.TCPKEEPALIVE:
			// Strip upstream keepalive; we set our own for clients
			continue
		case *dns.EDE:
			// RFC 8914: forward EDE as-is
			kept = append(kept, o)
		default:
			kept = append(kept, rr)
		}
	}
	resp.Pseudo = kept
}

// PrepareClientResponse adds proxy-specific EDNS0 options to a response
// being sent to a client (e.g., TCP keepalive, buffer size, padding).
// clientHasEDNS must be true when the originating query contained an OPT
// record; per RFC 6891, an OPT RR must not be added to the response if the
// client did not send one. When false, any EDNS0 options already present on
// resp (such as EDE from MakeBlockedResponse) are cleared before sending.
// clientHasPadding must be true when the originating query contained a PADDING
// option; per RFC 7830/8467 the proxy then adds padding to the response when
// the transport is TCP-based (isTCP true). Padding is never added to UDP
// responses (RFC 7830 s3.1).
func (m *Middleware) PrepareClientResponse(resp *dns.Msg, isTCP bool, clientHasEDNS bool, clientHasPadding bool) {
	if resp == nil {
		return
	}

	if !clientHasEDNS {
		// RFC 6891: do not include OPT in the response to a non-EDNS query.
		// Clear UDPSize so the library does not emit an OPT record, and remove
		// any EDNS0 options already attached (e.g. EDE from blocked responses).
		// Pack emits an OPT whenever any EDNS field is set (dnsutil.IsFlags),
		// so every one of them is cleared, not only the size and DO bit.
		resp.UDPSize = 0
		resp.Security = false
		resp.CompactAnswers = false
		resp.Delegation = false
		resp.Flags = 0
		resp.Version = 0
		resp.Pseudo = nil
		return
	}

	// RFC 9715: advertise the proxy's UDP payload size.
	resp.UDPSize = MaxUDPPayload

	// RFC 7828: TCP keepalive for client connections.
	if isTCP {
		m.addKeepaliveOption(resp, false)
	}

	// RFC 7830/8467: add block-length response padding (468-byte blocks) when
	// the client included a Padding option and the transport is TCP-based.
	// Padding MUST NOT be added to UDP responses (RFC 7830 s3.1).
	if isTCP && clientHasPadding {
		addPadding(resp, responsePaddingBlock)
	}
}

// ClientHasEDNS reports whether the client query contained an OPT record.
// After a full Unpack(), UDPSize is non-zero whenever the query carried OPT.
func ClientHasEDNS(query *dns.Msg) bool {
	if query == nil {
		return false
	}
	return query.UDPSize > 0
}

// DropUnsolicitedECS removes any ECS option from resp when the client's query
// carried none. ECS in a reply describes the subnet sent in that query (RFC
// 7871), so a client that sent none has nothing to receive, whatever an
// upstream or a cache entry holds.
func DropUnsolicitedECS(query, resp *dns.Msg) {
	if resp == nil || findECS(query) != nil {
		return
	}
	kept := resp.Pseudo[:0]
	for _, rr := range resp.Pseudo {
		if _, ok := rr.(*dns.SUBNET); !ok {
			kept = append(kept, rr)
		}
	}
	clear(resp.Pseudo[len(kept):])
	resp.Pseudo = kept
}

// ClientHasPadding reports whether the client query contained a PADDING option
// (RFC 7830). The server uses this to decide whether to add padding to the
// response over TCP-based transports (RFC 8467).
func ClientHasPadding(query *dns.Msg) bool {
	if query == nil {
		return false
	}
	for _, rr := range query.Pseudo {
		if _, ok := rr.(*dns.PADDING); ok {
			return true
		}
	}
	return false
}

// --- Padding Helpers (RFC 7830 / RFC 8467) ---

// randomJitter returns a cryptographically random integer in [0, maxExclusive).
// It uses 2 random bytes (0-65535) reduced via modulo. The distribution is
// perfectly uniform for power-of-two divisors (block=128: 65536 = 512*128)
// and has negligible bias (<0.001%) for non-power-of-two divisors (block=468).
// Returns 0 on crypto/rand failure so callers degrade gracefully to
// deterministic block-aligned padding.
func randomJitter(maxExclusive int) int {
	b := make([]byte, 2)
	if _, err := rand.Read(b); err != nil {
		return 0
	}
	return (int(b[0])<<8 | int(b[1])) % maxExclusive
}

// Padding block sizes from RFC 8467: s4.1 recommends 128 bytes for queries,
// s4.2 recommends 468 bytes for responses.
const (
	upstreamPaddingBlock = 128
	responsePaddingBlock = 468
)

// addPadding packs msg to measure its current wire size, then appends a PADDING
// option so the total is a multiple of block (RFC 8467: 128 bytes for queries,
// 468 for responses). A random jitter of 0-(block-1) bytes is added before
// alignment so the same content lands in different buckets across requests,
// preventing cross-query size fingerprinting (RFC 8467 s3). The 4-byte PADDING
// option header (type + length) is included so the final wire size is an exact
// multiple of block. The packed data is cleared so the message is repacked
// with the option included. No-op if packing fails (the message is then sent
// without padding).
func addPadding(msg *dns.Msg, block int) {
	if err := msg.Pack(); err != nil {
		msg.Data = nil
		return
	}
	size := len(msg.Data)
	msg.Data = nil
	// The final invariant is:
	//   (size + 4 + jitter + paddingData) % block == 0
	jitter := randomJitter(block)
	paddingData := (block - (size+4+jitter)%block) % block
	msg.Pseudo = append(msg.Pseudo, &dns.PADDING{Padding: strings.Repeat("00", jitter+paddingData)})
}

// --- DO Bit Helpers ---

// ClientRequestsDNSSEC returns true if the client query has DO=1.
func ClientRequestsDNSSEC(query *dns.Msg) bool {
	// Msg.Unpack hoists the DO bit out of the OPT record into the
	// message-level Security field; Pseudo never contains a *dns.OPT after a
	// wire round trip, so scanning it always answered false and the DO bit
	// was cleared in every response.
	return query != nil && query.Security
}

// --- ECS Handling (RFC 7871) ---

func (m *Middleware) addECSOption(clientQuery *dns.Msg, out *dns.Msg) {
	switch m.cfg.Privacy.ECS.Mode {
	case "strip":
		// Do not add ECS
		return
	case "forward":
		if ecs := m.ForwardedECS(clientQuery); ecs != nil {
			out.Pseudo = append(out.Pseudo, ecs.Clone().(dns.EDNS0))
		}
	case "substitute":
		ecs := buildSubstituteECS(m.cfg.Privacy.ECS.Subnet)
		if ecs != nil {
			out.Pseudo = append(out.Pseudo, ecs)
		}
	}
}

// ForwardedECS returns the client's ECS option that "forward" mode passes on
// to the upstreams, or nil when nothing is forwarded: another mode is
// configured, the client sent no ECS, or its subnet is not publicly routable.
//
// A private, loopback or otherwise non-public subnet tells an upstream nothing
// about where the client is, only how its network is laid out, and Google
// Public DNS answers such a query REFUSED, which DNSieve counts as a block
// signal. A /0 is forwarded: it is the client asking for no subnet to be used
// (RFC 7871 s7.1.2) and reveals nothing.
func (m *Middleware) ForwardedECS(query *dns.Msg) *dns.SUBNET {
	if m.cfg.Privacy.ECS.Mode != "forward" {
		return nil
	}
	ecs := findECS(query)
	if ecs == nil {
		return nil
	}
	if p, ok := ecsPrefix(ecs); !ok || (p.Bits() > 0 && !dnsmsg.IsPublicUnicast(p.Addr())) {
		return nil
	}
	return ecs
}

// ECSCacheKey returns the cache-key segment for the subnet ForwardedECS sends
// upstream, or "" when none is. Answers from ECS-aware upstreams are tailored
// to that subnet, so RFC 7871 s7.3 caches them per subnet; without this, one
// client's answer (and its subnet in the reply) would be served to all.
func (m *Middleware) ECSCacheKey(query *dns.Msg) string {
	ecs := m.ForwardedECS(query)
	if ecs == nil {
		return ""
	}
	p, _ := ecsPrefix(ecs)
	return "ECS=" + p.String()
}

// ecsPrefix returns the ECS option's source prefix with host bits cleared.
func ecsPrefix(ecs *dns.SUBNET) (netip.Prefix, bool) {
	p := netip.PrefixFrom(ecs.Address.Unmap(), int(ecs.Netmask))
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func findECS(msg *dns.Msg) *dns.SUBNET {
	if msg == nil {
		return nil
	}
	for _, rr := range msg.Pseudo {
		if s, ok := rr.(*dns.SUBNET); ok {
			return s
		}
	}
	return nil
}

func buildSubstituteECS(subnet string) *dns.SUBNET {
	if subnet == "" {
		return nil
	}
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return nil
	}
	ecs := &dns.SUBNET{
		Address: prefix.Addr(),
		Netmask: uint8(prefix.Bits()),
		Scope:   0,
	}
	if prefix.Addr().Is4() {
		ecs.Family = 1
	} else {
		ecs.Family = 2
	}
	return ecs
}

// --- Cookie Handling (RFC 7873) ---

// cookieStore maintains per-upstream cookie state for reoriginate mode.
type cookieStore struct {
	mu      sync.RWMutex
	clients map[string]string // upstreamAddr -> our client cookie (hex, 16 chars = 8 bytes)
	servers map[string]string // upstreamAddr -> server cookie (hex)
}

func newCookieStore() *cookieStore {
	return &cookieStore{
		clients: make(map[string]string),
		servers: make(map[string]string),
	}
}

func (cs *cookieStore) getClientCookie(upstream string) string {
	cs.mu.RLock()
	c, ok := cs.clients[upstream]
	cs.mu.RUnlock()
	if ok {
		return c
	}

	// Generate new 8-byte client cookie
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "0000000000000000"
	}
	cookie := hex.EncodeToString(b)

	cs.mu.Lock()
	cs.clients[upstream] = cookie
	cs.mu.Unlock()
	return cookie
}

func (cs *cookieStore) getServerCookie(upstream string) string {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.servers[upstream]
}

func (cs *cookieStore) setServerCookie(upstream, cookie string) {
	cs.mu.Lock()
	cs.servers[upstream] = cookie
	cs.mu.Unlock()
}

func (m *Middleware) addCookieOption(out *dns.Msg, upstreamAddr string) {
	switch m.cfg.Privacy.Cookies.Mode {
	case "strip":
		return
	case "reoriginate":
		if m.cookies == nil {
			return
		}
		clientCookie := m.cookies.getClientCookie(upstreamAddr)
		serverCookie := m.cookies.getServerCookie(upstreamAddr)
		cookie := &dns.COOKIE{Cookie: clientCookie + serverCookie}
		out.Pseudo = append(out.Pseudo, cookie)
	}
}

// ProcessResponseCookieOnly extracts the server cookie from an upstream
// response and stores it for the given upstream address. This must be
// called per-upstream immediately after each response is received so that
// the correct upstream address is associated with the cookie state. It does
// NOT strip the cookie from the message (that is done by
// ProcessUpstreamResponse when the best response is assembled for the client).
func (m *Middleware) ProcessResponseCookieOnly(resp *dns.Msg, upstreamAddr string) {
	if resp == nil {
		return
	}
	for _, rr := range resp.Pseudo {
		if cookie, ok := rr.(*dns.COOKIE); ok {
			m.processResponseCookie(cookie, upstreamAddr)
			return
		}
	}
}

func (m *Middleware) processResponseCookie(cookie *dns.COOKIE, upstreamAddr string) {
	if m.cfg.Privacy.Cookies.Mode != "reoriginate" || m.cookies == nil {
		return
	}
	// RFC 7873 s4.1: the client cookie is exactly 8 bytes (16 hex chars).
	// Server cookies must be 8-32 bytes (16-64 hex chars). Reject anything
	// outside that range; an oversized cookie from a rogue upstream is dropped.
	// Total valid range: 32 (16 client + 16 server min) to 80 (16+64 server max).
	if len(cookie.Cookie) < 32 || len(cookie.Cookie) > 80 {
		return
	}
	m.cookies.setServerCookie(upstreamAddr, cookie.Cookie[16:])
}

// --- NSID Handling (RFC 5001) ---

func (m *Middleware) addNSIDOption(clientQuery *dns.Msg, out *dns.Msg) {
	switch m.cfg.Privacy.NSID.Mode {
	case "strip":
		return
	case "forward":
		// Forward only if client requested NSID
		if hasNSID(clientQuery) {
			out.Pseudo = append(out.Pseudo, &dns.NSID{})
		}
	case "substitute":
		// Do not forward NSID to upstream; we handle it ourselves
		return
	}
}

// HandleNSIDSubstitute checks if the client requested NSID and we are in
// substitute mode. If so, adds our NSID to the response.
func (m *Middleware) HandleNSIDSubstitute(clientQuery, resp *dns.Msg) {
	if m.cfg.Privacy.NSID.Mode != "substitute" {
		return
	}
	if !hasNSID(clientQuery) {
		return
	}
	nsid := &dns.NSID{Nsid: hex.EncodeToString([]byte(m.cfg.Privacy.NSID.Value))}
	resp.Pseudo = append(resp.Pseudo, nsid)
}

func hasNSID(msg *dns.Msg) bool {
	if msg == nil {
		return false
	}
	for _, rr := range msg.Pseudo {
		if _, ok := rr.(*dns.NSID); ok {
			return true
		}
	}
	return false
}

// --- TCP Keepalive (RFC 7828) ---

func (m *Middleware) addKeepaliveOption(out *dns.Msg, forUpstream bool) {
	var timeoutSec int
	if forUpstream {
		timeoutSec = m.cfg.TCPKeepalive.UpstreamTimeoutSec
	} else {
		timeoutSec = m.cfg.TCPKeepalive.ClientTimeoutSec
	}
	// RFC 7828: timeout in units of 100 milliseconds
	ka := &dns.TCPKEEPALIVE{Timeout: uint16(timeoutSec * 10)}
	out.Pseudo = append(out.Pseudo, ka)
}

// --- DNAME Synthesis (RFC 6672) ---

// SynthesizeDNAME checks whether a DNS response contains a DNAME record
// that requires CNAME synthesis. Per RFC 6672, when a DNAME record matches
// a query, a synthetic CNAME must be present. If the upstream did not
// include it, this function synthesizes one.
func SynthesizeDNAME(query, resp *dns.Msg) {
	if resp == nil || len(query.Question) == 0 {
		return
	}
	qname := dnsmsg.LowerName(query.Question[0].Header().Name)

	for _, rr := range resp.Answer {
		dname, ok := rr.(*dns.DNAME)
		if !ok {
			continue
		}
		owner := dnsmsg.LowerName(dname.Header().Name)

		// Check if qname is under the DNAME owner
		if !isDNAMEMatch(qname, owner) {
			continue
		}

		// Check if a CNAME for qname already exists in the answer
		if hasCNAMEFor(resp, qname) {
			return
		}

		// Synthesize: replace owner suffix with DNAME target
		target := synthesizeCNAMETarget(qname, owner, dname.Target)
		if target == "" {
			continue
		}

		cname := &dns.CNAME{
			Hdr: dns.Header{
				Name:  query.Question[0].Header().Name,
				Class: dns.ClassINET,
				TTL:   dname.Header().TTL,
			},
		}
		cname.Target = target

		// Insert CNAME right after the DNAME in the answer section
		newAnswer := make([]dns.RR, 0, len(resp.Answer)+1)
		for _, a := range resp.Answer {
			newAnswer = append(newAnswer, a)
			if a == rr {
				newAnswer = append(newAnswer, cname)
			}
		}
		resp.Answer = newAnswer
		return
	}
}

func isDNAMEMatch(qname, owner string) bool {
	if qname == owner {
		return false // DNAME doesn't match the owner itself
	}
	return strings.HasSuffix(qname, "."+owner)
}

func hasCNAMEFor(resp *dns.Msg, qname string) bool {
	for _, rr := range resp.Answer {
		if _, ok := rr.(*dns.CNAME); ok {
			if dnsmsg.LowerName(rr.Header().Name) == qname {
				return true
			}
		}
	}
	return false
}

func synthesizeCNAMETarget(qname, owner, target string) string {
	// qname = "x.example.com.", owner = "example.com.", target = "example.net."
	// result = "x.example.net."
	prefix := qname[:len(qname)-len(owner)]
	return prefix + target
}

// --- DDR (RFC 9461/9462) ---

// HandleDDR checks if the query is for _dns.resolver.arpa and generates
// a SVCB response advertising the proxy's encrypted endpoints.
func HandleDDR(query *dns.Msg, cfg *config.Config) *dns.Msg {
	if !cfg.DDR.Enabled {
		return nil
	}
	if len(query.Question) == 0 {
		return nil
	}
	qname := dnsmsg.LowerName(query.Question[0].Header().Name)
	qtype := dns.RRToType(query.Question[0])

	if qname != "_dns.resolver.arpa." {
		return nil
	}
	if qtype != dns.TypeSVCB {
		return nil
	}

	resp := dnsmsg.NewReply(query)
	resp.RecursionAvailable = true

	// Advertise DoT if enabled
	if cfg.Downstream.DoT.Enabled {
		rec := &dns.SVCB{
			Hdr: dns.Header{
				Name:  "_dns.resolver.arpa.",
				Class: dns.ClassINET,
				TTL:   300,
			},
		}
		rec.Priority = 1
		rec.Target = "."
		// RFC 9461/9462: include ALPN and port so DDR clients can connect.
		// "dot" is the ALPN identifier for DNS-over-TLS (RFC 7858).
		rec.Value = []svcb.Pair{
			&svcb.ALPN{Alpn: []string{"dot"}},
			&svcb.PORT{Port: uint16(cfg.Downstream.DoT.Port)},
		}
		resp.Answer = append(resp.Answer, rec)
	}

	// Advertise DoH if enabled
	if cfg.Downstream.DoH.Enabled {
		rec := &dns.SVCB{
			Hdr: dns.Header{
				Name:  "_dns.resolver.arpa.",
				Class: dns.ClassINET,
				TTL:   300,
			},
		}
		rec.Priority = 2
		rec.Target = "."
		// RFC 9461/9462: include ALPN, port, and dohpath so DDR clients can
		// perform zero-config upgrade to DNS-over-HTTPS.
		// "h2" is HTTP/2 (RFC 7540), the mandatory transport for RFC 8484.
		rec.Value = []svcb.Pair{
			&svcb.ALPN{Alpn: []string{"h2"}},
			&svcb.PORT{Port: uint16(cfg.Downstream.DoH.Port)},
			&svcb.DOHPATH{Template: "/dns-query{?dns}"},
		}
		resp.Answer = append(resp.Answer, rec)
	}

	if len(resp.Answer) == 0 {
		resp.Rcode = dns.RcodeNameError
	}

	return resp
}

// --- RFC 9715: Truncation Check ---

// UDPResponseLimit returns the largest UDP response, in bytes, that may be
// sent to a client: its advertised EDNS0 buffer size, capped at the RFC 9715
// recommended 1232 bytes. clientUDPSize is the client query's UDPSize field;
// 0 means no OPT record was sent and selects the 512-byte RFC 1035 limit.
// TCP-based transports are never truncated (RFC 7766), so callers apply this
// to UDP only.
func UDPResponseLimit(clientUDPSize uint16) int {
	limit := int(clientUDPSize)
	if limit <= 0 {
		limit = 512 // RFC 6891 default for non-EDNS clients
	}
	return min(limit, MaxUDPPayload)
}

// MakeTruncatedResponse creates a minimal response with TC=1.
func MakeTruncatedResponse(query *dns.Msg) *dns.Msg {
	resp := dnsmsg.NewReply(query)
	resp.Truncated = true
	resp.RecursionAvailable = true
	// RFC 6891 s6.2.5: a response to an EDNS query carries an OPT record,
	// and RFC 3225 requires the DO bit to be echoed. This message replaces
	// one that PrepareClientResponse had already fitted with both, so
	// rebuilding them here keeps a TC=1 reply from looking like it came from
	// a resolver that does not speak EDNS, which can push clients into
	// downgrading later queries.
	if ClientHasEDNS(query) {
		resp.UDPSize = MaxUDPPayload
		resp.Security = query.Security
	}
	return resp
}
