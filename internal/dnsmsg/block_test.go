// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/testutil"
)

// Shared test helpers; see internal/testutil.
var (
	makeQuery     = testutil.Query
	hasEDEBlocked = testutil.HasEDEBlocked
)

func makeReply(query *dns.Msg, rcode int, answers ...dns.RR) *dns.Msg {
	resp := NewReply(query)
	resp.Rcode = uint16(rcode)
	resp.Answer = append(resp.Answer, answers...)
	return resp
}

func TestInspectResponse_NilMessage(t *testing.T) {
	result := InspectResponse(nil)
	if !result.ServFail {
		t.Error("nil message should be marked as ServFail")
	}
}

func TestInspectResponse_NormalA(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})

	result := InspectResponse(resp)
	if result.Blocked {
		t.Error("normal A record should not be blocked")
	}
	if result.ServFail {
		t.Error("normal A record should not be ServFail")
	}
}

func TestInspectResponse_BlockedA_ZeroIP(t *testing.T) {
	query := makeQuery("malware.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.A{
		Hdr: dns.Header{Name: "malware.example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.AddrFrom4([4]byte{})},
	})

	result := InspectResponse(resp)
	if !result.Blocked {
		t.Error("0.0.0.0 A answer should be detected as blocked")
	}
}

func TestInspectResponse_BlockedAAAA_ZeroIP(t *testing.T) {
	query := makeQuery("malware.example.com", dns.TypeAAAA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.AAAA{
		Hdr:  dns.Header{Name: "malware.example.com.", Class: dns.ClassINET, TTL: 300},
		AAAA: rdata.AAAA{Addr: netip.IPv6Unspecified()},
	})

	result := InspectResponse(resp)
	if !result.Blocked {
		t.Error(":: AAAA answer should be detected as blocked")
	}
}

func TestInspectResponse_NormalAAAA(t *testing.T) {
	query := makeQuery("example.com", dns.TypeAAAA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.AAAA{
		Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		AAAA: rdata.AAAA{Addr: netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")},
	})

	result := InspectResponse(resp)
	if result.Blocked {
		t.Error("normal AAAA record should not be blocked")
	}
}

func TestInspectResponse_SERVFAIL(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeServerFailure)

	result := InspectResponse(resp)
	if !result.ServFail {
		t.Error("SERVFAIL should be detected")
	}
	if result.Blocked {
		t.Error("SERVFAIL should not be treated as blocked")
	}
}

func TestInspectResponse_REFUSED(t *testing.T) {
	query := makeQuery("malware.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeRefused)

	result := InspectResponse(resp)
	if !result.Blocked {
		t.Error("REFUSED should be detected as blocked")
	}
}

func TestInspectResponse_NXDOMAIN_NoAuthority_Quad9Block(t *testing.T) {
	query := makeQuery("malware.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeNameError)

	result := InspectResponse(resp)
	if !result.Blocked {
		t.Error("NXDOMAIN with no authority should be detected as blocked (Quad9 style)")
	}
	if !result.NXDomain {
		t.Error("NXDOMAIN flag should be set")
	}
}

func TestInspectResponse_NXDOMAIN_WithAuthority_Genuine(t *testing.T) {
	query := makeQuery("nonexistent.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeNameError)
	resp.Ns = append(resp.Ns, &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900},
		SOA: rdata.SOA{
			Ns:      "ns1.example.com.",
			Mbox:    "admin.example.com.",
			Serial:  2024010101,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minttl:  300,
		},
	})

	result := InspectResponse(resp)
	if result.Blocked {
		t.Error("genuine NXDOMAIN with SOA should NOT be blocked")
	}
	if !result.NXDomain {
		t.Error("NXDomain flag should still be set")
	}
}

func TestInspectResponse_NoRecords(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess)

	result := InspectResponse(resp)
	if result.Blocked {
		t.Error("NODATA (no records) should not be blocked by default")
	}
}

func TestInspectResponse_MixedAnswers_OneBlocked(t *testing.T) {
	query := makeQuery("test.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess,
		&dns.A{
			Hdr: dns.Header{Name: "test.example.com.", Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
		},
		&dns.A{
			Hdr: dns.Header{Name: "test.example.com.", Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.AddrFrom4([4]byte{})},
		},
	)

	result := InspectResponse(resp)
	if !result.Blocked {
		t.Error("response with 0.0.0.0 in answers should be blocked")
	}
}

func TestInspectWireResponse_Valid(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})
	if err := resp.Pack(); err != nil {
		t.Fatalf("failed to pack: %v", err)
	}
	wire := make([]byte, len(resp.Data))
	copy(wire, resp.Data)

	msg, result := InspectWireResponse(wire)
	if msg == nil {
		t.Fatal("parsed msg should not be nil")
	}
	if result.Blocked {
		t.Error("normal response should not be blocked")
	}
}

func TestInspectWireResponse_Invalid(t *testing.T) {
	_, result := InspectWireResponse([]byte{0xff, 0xff, 0xff})
	if !result.ServFail {
		t.Error("invalid wire data should be treated as ServFail")
	}
}

func TestMakeBlockedResponse_NullMode_A(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "dns.quad9.net")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("null mode A: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("null mode A: expected 1 answer record, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("null mode A: expected *dns.A, got %T", resp.Answer[0])
	}
	if a.Addr != netip.AddrFrom4([4]byte{0, 0, 0, 0}) {
		t.Errorf("null mode A: addr=%s, want 0.0.0.0", a.Addr)
	}
	if !hasEDEBlocked(resp) {
		t.Error("null mode A: expected EDE Blocked (code 15)")
	}
}

func TestMakeBlockedResponse_NullMode_AAAA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeAAAA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "dns.quad9.net")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("null mode AAAA: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("null mode AAAA: expected 1 answer record, got %d", len(resp.Answer))
	}
	aaaa, ok := resp.Answer[0].(*dns.AAAA)
	if !ok {
		t.Fatalf("null mode AAAA: expected *dns.AAAA, got %T", resp.Answer[0])
	}
	if aaaa.Addr != netip.IPv6Unspecified() {
		t.Errorf("null mode AAAA: addr=%s, want ::", aaaa.Addr)
	}
	if !hasEDEBlocked(resp) {
		t.Error("null mode AAAA: expected EDE Blocked (code 15)")
	}
}

// TestMakeBlockedResponse_NullMode_OtherTypes pins that null mode answers a
// type other than A and AAAA with NODATA carrying a synthesized SOA, as
// nodata mode does: RFC 2308 s5 says a negative answer without an SOA
// should not be cached, so without it every lookup would come back.
func TestMakeBlockedResponse_NullMode_OtherTypes(t *testing.T) {
	const ttl = 3600
	for _, qtype := range []uint16{dns.TypeMX, dns.TypeTXT, dns.TypeCNAME, dns.TypeSRV, dns.TypeSOA, dns.TypeHTTPS} {
		name := dns.TypeToString[qtype]
		resp := MakeBlockedResponse(makeQuery("blocked.example.com", qtype), ede15(BlockingModeNull, ttl), "")
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
			t.Errorf("%s: rcode=%s with %d answers, want NODATA", name, dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
		if len(resp.Ns) != 1 {
			t.Fatalf("%s: %d authority records, want the synthesized SOA", name, len(resp.Ns))
		}
		soa, ok := resp.Ns[0].(*dns.SOA)
		if !ok || soa.Hdr.Name != "blocked.example.com." || soa.Hdr.TTL != ttl || soa.Minttl != ttl {
			t.Errorf("%s: authority %v, want an SOA for the name with TTL and MINIMUM %d", name, resp.Ns[0], ttl)
		}
		if !hasEDEBlocked(resp) {
			t.Errorf("%s: expected EDE Blocked (code 15)", name)
		}
	}
	// A and AAAA get an answer, so no SOA.
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if resp := MakeBlockedResponse(makeQuery("blocked.example.com", qtype), ede15(BlockingModeNull, ttl), ""); len(resp.Ns) != 0 {
			t.Errorf("%s: %d authority records, want none beside the answer", dns.TypeToString[qtype], len(resp.Ns))
		}
	}
}

func TestMakeBlockedResponse_NXDomainMode_A(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "security.cloudflare-dns.com")

	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("nxdomain mode A: rcode=%s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Errorf("nxdomain mode A: expected no answer records, got %d", len(resp.Answer))
	}
	if !hasEDEBlocked(resp) {
		t.Error("nxdomain mode A: expected EDE Blocked (code 15)")
	}
}

func TestMakeBlockedResponse_NXDomainMode_AAAA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeAAAA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "")

	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("nxdomain mode AAAA: rcode=%s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Errorf("nxdomain mode AAAA: expected no answers, got %d", len(resp.Answer))
	}
}

func TestMakeBlockedResponse_NODATAMode_A(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNODATA, DefaultBlockedTTL), "dns.quad9.net")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("nodata mode A: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Errorf("nodata mode A: expected no answer records, got %d", len(resp.Answer))
	}
	if !hasEDEBlocked(resp) {
		t.Error("nodata mode A: expected EDE Blocked (code 15)")
	}
}

func TestMakeBlockedResponse_NODATAMode_AAAA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeAAAA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNODATA, DefaultBlockedTTL), "")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("nodata mode AAAA: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Errorf("nodata mode AAAA: expected no answers, got %d", len(resp.Answer))
	}
}

func TestMakeBlockedResponse_RefusedMode_A(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeRefused, DefaultBlockedTTL), "dns.quad9.net")

	if resp.Rcode != dns.RcodeRefused {
		t.Errorf("refused mode A: rcode=%s, want REFUSED", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Errorf("refused mode A: expected no answer records, got %d", len(resp.Answer))
	}
	if !hasEDEBlocked(resp) {
		t.Error("refused mode A: expected EDE Blocked (code 15)")
	}
}

func TestMakeBlockedResponse_RefusedMode_AAAA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeAAAA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeRefused, DefaultBlockedTTL), "")

	if resp.Rcode != dns.RcodeRefused {
		t.Errorf("refused mode AAAA: rcode=%s, want REFUSED", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Errorf("refused mode AAAA: expected no answers, got %d", len(resp.Answer))
	}
}

func TestMakeBlockedResponse_EDE_WithBlockedBy(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "dns.quad9.net")

	var ede *dns.EDE
	for _, rr := range resp.Pseudo {
		if e, ok := rr.(*dns.EDE); ok {
			ede = e
			break
		}
	}
	if ede == nil {
		t.Fatal("expected EDE option in Pseudo section")
	}
	if ede.InfoCode != dns.ExtendedErrorBlocked {
		t.Errorf("EDE InfoCode=%d, want %d (Blocked)", ede.InfoCode, dns.ExtendedErrorBlocked)
	}
	want := "Blocked (dns.quad9.net)"
	if ede.ExtraText != want {
		t.Errorf("EDE ExtraText=%q, want %q", ede.ExtraText, want)
	}
}

func TestMakeBlockedResponse_EDE_WithoutBlockedBy(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	var ede *dns.EDE
	for _, rr := range resp.Pseudo {
		if e, ok := rr.(*dns.EDE); ok {
			ede = e
			break
		}
	}
	if ede == nil {
		t.Fatal("expected EDE option in Pseudo section")
	}
	if ede.ExtraText != "Blocked (unknown)" {
		t.Errorf("EDE ExtraText=%q, want \"Blocked (unknown)\"", ede.ExtraText)
	}
}

// ede15 is a block reply with EDE 15 and the default text, which
// blocking.ede_code = 15 gives.
func ede15(mode string, ttl uint32) BlockReply {
	return BlockReply{Mode: mode, TTL: ttl, EDECode: dns.ExtendedErrorBlocked, EDEText: DefaultBlockEDEText}
}

// TestMakeBlockedResponse_NoEDEByDefault pins that a block reply carries no
// EDE unless a code is set: blocking.ede_code defaults to 0.
func TestMakeBlockedResponse_NoEDEByDefault(t *testing.T) {
	for _, mode := range []string{BlockingModeNull, BlockingModeNXDomain, BlockingModeNODATA, BlockingModeRefused} {
		resp := MakeBlockedResponse(makeQuery("blocked.example.com", dns.TypeA), BlockReply{Mode: mode, TTL: 60}, "dns.quad9.net")
		for _, rr := range resp.Pseudo {
			if _, ok := rr.(*dns.EDE); ok {
				t.Errorf("mode %s: EDE sent with ede_code 0", mode)
			}
		}
	}
}

// TestMakeBlockedResponse_CustomEDE pins that the configured code is sent,
// with {source} in the text replaced and an empty text left empty.
func TestMakeBlockedResponse_CustomEDE(t *testing.T) {
	for _, tc := range []struct {
		code         uint16
		text, source string
		wantText     string
	}{
		{dns.ExtendedErrorCensored, "Censored by {source}", "Quad9", "Censored by Quad9"},
		{dns.ExtendedErrorFiltered, "{source}: {source}", "NextDNS", "NextDNS: NextDNS"},
		{dns.ExtendedErrorBlocked, "Blocked", "Quad9", "Blocked"},
		{dns.ExtendedErrorFiltered, "", "Quad9", ""},
	} {
		r := BlockReply{Mode: BlockingModeNXDomain, TTL: 60, EDECode: tc.code, EDEText: tc.text}
		resp := MakeBlockedResponse(makeQuery("blocked.example.com", dns.TypeA), r, tc.source)
		var got []*dns.EDE
		for _, rr := range resp.Pseudo {
			if e, ok := rr.(*dns.EDE); ok {
				got = append(got, e)
			}
		}
		if len(got) != 1 || got[0].InfoCode != tc.code || got[0].ExtraText != tc.wantText {
			t.Errorf("code %d text %q: got %v, want one EDE %d %q", tc.code, tc.text, got, tc.code, tc.wantText)
		}
	}
}

// TestMakeBlockedResponse_CustomAddresses pins that null mode answers with
// the configured addresses, and with 0.0.0.0 and :: when none are set.
func TestMakeBlockedResponse_CustomAddresses(t *testing.T) {
	custom := BlockReply{Mode: BlockingModeNull, TTL: 60, IPv4: netip.MustParseAddr("192.0.2.10"), IPv6: netip.MustParseAddr("2001:db8::10")}
	for _, tc := range []struct {
		r     BlockReply
		qtype uint16
		want  string
	}{
		{custom, dns.TypeA, "192.0.2.10"},
		{custom, dns.TypeAAAA, "2001:db8::10"},
		{BlockReply{Mode: BlockingModeNull, TTL: 60}, dns.TypeA, "0.0.0.0"},
		{BlockReply{Mode: BlockingModeNull, TTL: 60}, dns.TypeAAAA, "::"},
	} {
		resp := MakeBlockedResponse(makeQuery("blocked.example.com", tc.qtype), tc.r, "")
		var got string
		if len(resp.Answer) == 1 {
			switch rr := resp.Answer[0].(type) {
			case *dns.A:
				got = rr.A.Addr.String()
			case *dns.AAAA:
				got = rr.AAAA.Addr.String()
			}
		}
		if got != tc.want {
			t.Errorf("%s with %v: answer %q, want %q", dns.TypeToString[tc.qtype], tc.r.IPv4, got, tc.want)
		}
	}
}

func TestMakeBlockedResponse_EDE_AllModes(t *testing.T) {
	modes := []string{BlockingModeNull, BlockingModeNXDomain, BlockingModeNODATA, BlockingModeRefused}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			query := makeQuery("blocked.example.com", dns.TypeA)
			resp := MakeBlockedResponse(query, ede15(mode, DefaultBlockedTTL), "test-upstream")

			if !hasEDEBlocked(resp) {
				t.Errorf("mode %s: expected EDE Blocked (code 15)", mode)
			}
		})
	}
}

func TestMakeBlockedResponse_UDPSizeSet(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	if resp.UDPSize == 0 {
		t.Error("UDPSize should be non-zero so OPT record is always emitted")
	}
}

func TestMakeBlockedResponse_IDEchoed(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	query.ID = 0xABCD
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	if resp.ID != query.ID {
		t.Errorf("ID=%04x, want %04x", resp.ID, query.ID)
	}
}

func TestMakeBlockedResponse_RecursionAvailable(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	if !resp.RecursionAvailable {
		t.Error("RA bit should be set in blocked response")
	}
}

func TestMakeBlockedResponse_DefaultMode_FallsBackToNull(t *testing.T) {
	// An empty string mode should default to null behavior.
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15("", DefaultBlockedTTL), "")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("default mode A: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("default mode A: expected 1 answer, got %d", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("default mode A: expected *dns.A, got %T", resp.Answer[0])
	}
	if a.Addr != netip.AddrFrom4([4]byte{0, 0, 0, 0}) {
		t.Errorf("default mode A: addr=%s, want 0.0.0.0", a.Addr)
	}
}

func TestMakeBlockedResponse_WireRoundTrip_AllModes(t *testing.T) {
	modes := []struct {
		mode  string
		rcode uint16
	}{
		{BlockingModeNull, dns.RcodeSuccess},
		{BlockingModeNXDomain, dns.RcodeNameError},
		{BlockingModeNODATA, dns.RcodeSuccess},
		{BlockingModeRefused, dns.RcodeRefused},
	}
	for _, tc := range modes {
		t.Run(tc.mode, func(t *testing.T) {
			query := makeQuery("blocked.example.com", dns.TypeA)
			resp := MakeBlockedResponse(query, ede15(tc.mode, DefaultBlockedTTL), "test-upstream")

			if err := resp.Pack(); err != nil {
				t.Fatalf("Pack: %v", err)
			}
			wire := make([]byte, len(resp.Data))
			copy(wire, resp.Data)

			got := new(dns.Msg)
			got.Data = wire
			if err := got.Unpack(); err != nil {
				t.Fatalf("Unpack: %v", err)
			}
			if got.Rcode != tc.rcode {
				t.Errorf("after roundtrip rcode=%s, want %s",
					dns.RcodeToString[got.Rcode], dns.RcodeToString[tc.rcode])
			}
			if !hasEDEBlocked(got) {
				t.Error("after roundtrip: EDE Blocked not preserved")
			}
		})
	}
}

func TestMakeBlockedResponse_NullMode_CorrectName(t *testing.T) {
	// Verify the synthesized answer record uses the correct query name.
	query := makeQuery("specific.blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	if resp.Answer[0].Header().Name != "specific.blocked.example.com." {
		t.Errorf("answer name=%s, want specific.blocked.example.com.",
			resp.Answer[0].Header().Name)
	}
}

func TestMakeBlockedResponse_NullMode_TTL(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	if len(resp.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answer))
	}
	if resp.Answer[0].Header().TTL != DefaultBlockedTTL {
		t.Errorf("answer TTL=%d, want %d", resp.Answer[0].Header().TTL, DefaultBlockedTTL)
	}
}

func TestExtractMinTTL_Normal(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess,
		&dns.A{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr("1.2.3.4")},
		},
		&dns.A{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 100},
			A:   rdata.A{Addr: netip.MustParseAddr("5.6.7.8")},
		},
	)
	min := ExtractMinTTL(resp)
	if min != 100 {
		t.Errorf("expected min TTL 100, got %d", min)
	}
}

func TestExtractMinTTL_Nil(t *testing.T) {
	if got := ExtractMinTTL(nil); got != 0 {
		t.Errorf("ExtractMinTTL(nil) = %d, want 0", got)
	}
}

func TestExtractMinTTL_NoRecords(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess)
	if got := ExtractMinTTL(resp); got != 0 {
		t.Errorf("ExtractMinTTL(empty) = %d, want 0", got)
	}
}

func TestExtractMinTTL_AuthorityOnly(t *testing.T) {
	query := makeQuery("nonexistent.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeNameError)
	resp.Ns = append(resp.Ns, &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 600},
		SOA: rdata.SOA{Ns: "ns1.example.com.", Mbox: "admin.example.com.", Minttl: 300},
	})
	got := ExtractMinTTL(resp)
	if got != 600 {
		t.Errorf("ExtractMinTTL(authority only) = %d, want 600", got)
	}
}

// --- HasDNSSEC detection (RFC 3225 / RFC 4034) ---

// TestInspectResponse_HasDNSSEC_False_Normal verifies that a plain A response
// without RRSIG records and without the AD bit is not tagged as HasDNSSEC.
func TestInspectResponse_HasDNSSEC_False_Normal(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})

	result := InspectResponse(resp)
	if result.HasDNSSEC {
		t.Error("plain A response without RRSIG/AD should have HasDNSSEC=false")
	}
}

// TestInspectResponse_HasDNSSEC_ADSet verifies that a response with the
// AD (Authenticated Data) bit set is tagged HasDNSSEC=true. AD=1 means
// the upstream validated the full DNSSEC chain.
func TestInspectResponse_HasDNSSEC_ADSet(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})
	resp.AuthenticatedData = true

	result := InspectResponse(resp)
	if !result.HasDNSSEC {
		t.Error("response with AD=1 should have HasDNSSEC=true")
	}
}

// TestInspectResponse_HasDNSSEC_RRSIGInAnswer verifies that a response with
// RRSIG records in the Answer section is tagged HasDNSSEC=true.
func TestInspectResponse_HasDNSSEC_RRSIGInAnswer(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess,
		&dns.A{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
		},
		&dns.RRSIG{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			RRSIG: rdata.RRSIG{
				TypeCovered: dns.TypeA,
				Algorithm:   8, // RSA/SHA-256
				Labels:      2,
				OrigTTL:     300,
				SignerName:  "example.com.",
			},
		},
	)

	result := InspectResponse(resp)
	if !result.HasDNSSEC {
		t.Error("response with RRSIG in Answer should have HasDNSSEC=true")
	}
	if result.Blocked {
		t.Error("RRSIG-carrying response should not be blocked")
	}
}

// TestInspectResponse_HasDNSSEC_RRSIGInAuthority verifies that a response
// with RRSIG in the Authority section (e.g., NSEC/NSEC3 denial proofs) is
// tagged HasDNSSEC=true.
func TestInspectResponse_HasDNSSEC_RRSIGInAuthority(t *testing.T) {
	query := makeQuery("nonexistent.example.com", dns.TypeA)
	// Genuine NXDOMAIN with SOA + RRSIG covering the SOA in Authority
	resp := makeReply(query, dns.RcodeNameError)
	resp.Ns = append(resp.Ns,
		&dns.SOA{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900},
			SOA: rdata.SOA{Ns: "ns1.example.com.", Mbox: "admin.example.com."},
		},
		&dns.RRSIG{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900},
			RRSIG: rdata.RRSIG{
				TypeCovered: dns.TypeSOA,
				Algorithm:   8,
				Labels:      2,
				OrigTTL:     900,
				SignerName:  "example.com.",
			},
		},
	)

	result := InspectResponse(resp)
	if !result.HasDNSSEC {
		t.Error("NXDOMAIN response with RRSIG in Authority should have HasDNSSEC=true")
	}
	if result.Blocked {
		t.Error("genuine NXDOMAIN with SOA+RRSIG should not be blocked")
	}
	if !result.NXDomain {
		t.Error("NXDomain flag should be set")
	}
}

// TestInspectResponse_HasDNSSEC_SERVFAIL_False verifies that SERVFAIL
// responses are never tagged HasDNSSEC, even if the message somehow carries
// an AD bit (SERVFAIL is returned before DNSSEC detection runs).
func TestInspectResponse_HasDNSSEC_SERVFAIL_False(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeServerFailure)
	resp.AuthenticatedData = true // ignored for SERVFAIL

	result := InspectResponse(resp)
	if result.HasDNSSEC {
		t.Error("SERVFAIL response should never have HasDNSSEC=true")
	}
	if !result.ServFail {
		t.Error("should be ServFail")
	}
}

// TestInspectResponse_HasDNSSEC_Refused verifies that a REFUSED (blocked)
// response with AD=1 still has HasDNSSEC=true; the proxy can record both
// facts but the blocked flag takes precedence in upstream selection.
func TestInspectResponse_HasDNSSEC_Refused_WithAD(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeRefused)
	resp.AuthenticatedData = true

	result := InspectResponse(resp)
	if !result.Blocked {
		t.Error("REFUSED should be blocked")
	}
	if !result.HasDNSSEC {
		t.Error("REFUSED + AD=1 should still record HasDNSSEC=true")
	}
}

// TestInspectResponse_HasDNSSEC_OnlyAnswer verifies RRSIG only in Answer
// (not Authority) is still detected.
func TestInspectResponse_HasDNSSEC_NoRRSIG_OnlySOA(t *testing.T) {
	query := makeQuery("nonexistent.example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeNameError)
	resp.Ns = append(resp.Ns, &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900},
		SOA: rdata.SOA{Ns: "ns1.example.com.", Mbox: "admin.example.com."},
	})
	// SOA without RRSIG -- unsigned NXDOMAIN

	result := InspectResponse(resp)
	if result.HasDNSSEC {
		t.Error("NXDOMAIN with SOA but no RRSIG should have HasDNSSEC=false")
	}
}

// =============================================================================
// F-02: BADCOOKIE (RFC 7873) tests
// =============================================================================

// TestInspectResponse_BADCOOKIE_TreatedAsServFail verifies that RCODE 23
// (BADCOOKIE) is treated as a server failure so it is never cached or
// selected as a valid upstream response.
func TestInspectResponse_BADCOOKIE_TreatedAsServFail(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, int(dns.RcodeBadCookie))

	result := InspectResponse(resp)
	if !result.ServFail {
		t.Error("BADCOOKIE should be treated as ServFail")
	}
	if result.Blocked {
		t.Error("BADCOOKIE should not be treated as blocked")
	}
}

// TestInspectResponse_BADCOOKIE_NotBlocked verifies BADCOOKIE is not
// misclassified as a block signal.
func TestInspectResponse_BADCOOKIE_NotBlocked(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, int(dns.RcodeBadCookie))
	// Add some answer records to ensure the block-IP check path isn't reached
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: netip.MustParseAddr("93.184.216.34")},
	})

	result := InspectResponse(resp)
	if !result.ServFail {
		t.Error("BADCOOKIE should be ServFail even with answer records")
	}
	if result.Blocked {
		t.Error("BADCOOKIE should not be blocked")
	}
}

// TestInspectResponse_BADCOOKIE_HasDNSSEC_False verifies BADCOOKIE does not
// trigger DNSSEC detection.
func TestInspectResponse_BADCOOKIE_HasDNSSEC_False(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, int(dns.RcodeBadCookie))
	resp.AuthenticatedData = true

	result := InspectResponse(resp)
	if result.HasDNSSEC {
		t.Error("BADCOOKIE response should not have HasDNSSEC=true")
	}
}

// =============================================================================
// Additional InspectResponse edge cases
// =============================================================================

// TestExtractMinTTL_EmptyMessage verifies ExtractMinTTL returns 0 for
// messages with no records.
func TestExtractMinTTL_EmptyMessage(t *testing.T) {
	msg := new(dns.Msg)
	if ttl := ExtractMinTTL(msg); ttl != 0 {
		t.Errorf("expected 0 for empty message, got %d", ttl)
	}
}

// TestExtractMinTTL_MultipleRecords verifies min TTL extraction.
func TestExtractMinTTL_MultipleRecords(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := makeReply(query, dns.RcodeSuccess,
		&dns.A{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr("1.2.3.4")},
		},
		&dns.A{
			Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60},
			A:   rdata.A{Addr: netip.MustParseAddr("5.6.7.8")},
		},
	)
	if ttl := ExtractMinTTL(resp); ttl != 60 {
		t.Errorf("expected 60, got %d", ttl)
	}
}

// TestMakeBlockedResponse_PreservesQueryID verifies the blocked response
// carries the query's transaction ID.
func TestMakeBlockedResponse_PreservesQueryID(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	query.ID = 12345

	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "test-upstream")
	if resp.ID != 12345 {
		t.Errorf("expected ID=12345, got %d", resp.ID)
	}
}

// TestMakeBlockedResponse_HasEDERecord verifies that blocked responses include
// an EDE pseudo-record (RFC 8914).
func TestMakeBlockedResponse_HasEDERecord(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "")

	hasEDE := false
	for _, rr := range resp.Pseudo {
		if _, ok := rr.(*dns.EDE); ok {
			hasEDE = true
			break
		}
	}
	if !hasEDE {
		t.Error("blocked response should include an EDE record")
	}
}

// TestMakeBlockedResponse_InvalidMode verifies that an unknown blocking mode
// defaults to null-route (RcodeSuccess with 0.0.0.0 answer).
func TestMakeBlockedResponse_InvalidMode(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15("invalid_mode", DefaultBlockedTTL), "")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("unknown mode should default to null-route (NOERROR), got %s",
			dns.RcodeToString[resp.Rcode])
	}
}

// --- RFC 2308: Negative caching SOA in blocked responses ---

// TestMakeBlockedResponse_NXDOMAIN_HasSOA verifies that NXDOMAIN blocked
// responses include a synthesized SOA in the Authority section per RFC 2308.
func TestMakeBlockedResponse_NXDOMAIN_HasSOA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "upstream")

	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("NXDOMAIN mode: rcode=%s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Ns) == 0 {
		t.Fatal("RFC 2308: NXDOMAIN blocked response must include SOA in Authority section")
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("Authority record should be SOA, got %T", resp.Ns[0])
	}
	if soa.Ns == "" {
		t.Error("synthesized SOA must have a non-empty MNAME")
	}
	if soa.Minttl == 0 {
		t.Error("synthesized SOA MINIMUM must be non-zero for negative caching TTL")
	}
	if soa.Header().TTL != DefaultBlockedTTL {
		t.Errorf("SOA TTL = %d, want %d", soa.Header().TTL, DefaultBlockedTTL)
	}
	if soa.Header().Name != "blocked.example.com." {
		t.Errorf("SOA owner = %s, want blocked.example.com.", soa.Header().Name)
	}
}

// TestMakeBlockedResponse_NODATA_HasSOA verifies that NODATA blocked
// responses include a synthesized SOA in the Authority section per RFC 2308.
func TestMakeBlockedResponse_NODATA_HasSOA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNODATA, DefaultBlockedTTL), "upstream")

	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("NODATA mode: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) != 0 {
		t.Error("NODATA mode: answer section must be empty")
	}
	if len(resp.Ns) == 0 {
		t.Fatal("RFC 2308: NODATA blocked response must include SOA in Authority section")
	}
	if _, ok := resp.Ns[0].(*dns.SOA); !ok {
		t.Fatalf("NODATA Authority record should be SOA, got %T", resp.Ns[0])
	}
}

// TestMakeBlockedResponse_Null_NoSOA verifies that null-mode blocked
// responses do NOT include a spurious SOA (they have a synthesized answer).
func TestMakeBlockedResponse_Null_NoSOA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNull, DefaultBlockedTTL), "upstream")

	if len(resp.Ns) != 0 {
		t.Error("null-mode blocked response should not include Authority section SOA")
	}
}

// TestMakeBlockedResponse_Refused_NoSOA verifies that refused-mode blocked
// responses do NOT include a spurious SOA.
func TestMakeBlockedResponse_Refused_NoSOA(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeRefused, DefaultBlockedTTL), "upstream")

	if len(resp.Ns) != 0 {
		t.Error("refused-mode blocked response should not include Authority section SOA")
	}
}

// TestMakeBlockedResponse_NXDOMAIN_NoQuestion_NoSOA verifies that if the
// query has no question section, no SOA is added (safe fallback).
func TestMakeBlockedResponse_NXDOMAIN_NoQuestion_NoSOA(t *testing.T) {
	query := new(dns.Msg)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "upstream")

	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("rcode=%s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
	// No SOA should be synthesized when there is no question
	if len(resp.Ns) != 0 {
		t.Error("no SOA should be synthesized when query has no question section")
	}
}

// TestMakeBlockedResponse_NXDOMAIN_SOA_WireRoundTrip verifies that the
// synthesized SOA in an NXDOMAIN blocked response survives Pack/Unpack.
// Per RFC 2308, the SOA must be present and readable by downstream resolvers
// that rely on the MINIMUM field for negative caching TTL.
func TestMakeBlockedResponse_NXDOMAIN_SOA_WireRoundTrip(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "")

	if err := resp.Pack(); err != nil {
		t.Fatalf("Pack: %v", err)
	}
	wire := make([]byte, len(resp.Data))
	copy(wire, resp.Data)

	got := new(dns.Msg)
	got.Data = wire
	if err := got.Unpack(); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	if len(got.Ns) == 0 {
		t.Fatal("SOA should be present in Authority section after roundtrip")
	}
	soa, ok := got.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("first Authority RR type=%T, want *dns.SOA", got.Ns[0])
	}
	if soa.Minttl != DefaultBlockedTTL {
		t.Errorf("SOA Minttl=%d, want %d (DefaultBlockedTTL)", soa.Minttl, DefaultBlockedTTL)
	}
}

// TestMakeBlockedResponse_NODATA_SOA_WireRoundTrip verifies that the SOA in
// a NODATA (NOERROR empty) blocked response also survives Pack/Unpack.
func TestMakeBlockedResponse_NODATA_SOA_WireRoundTrip(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNODATA, DefaultBlockedTTL), "")

	if err := resp.Pack(); err != nil {
		t.Fatalf("Pack: %v", err)
	}
	wire := make([]byte, len(resp.Data))
	copy(wire, resp.Data)

	got := new(dns.Msg)
	got.Data = wire
	if err := got.Unpack(); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	if len(got.Ns) == 0 {
		t.Fatal("SOA should be present in Authority section after roundtrip")
	}
	if _, ok := got.Ns[0].(*dns.SOA); !ok {
		t.Fatalf("first Authority RR type=%T, want *dns.SOA", got.Ns[0])
	}
}

// TestMakeBlockedResponse_NXDOMAIN_SOA_MinimumTTL verifies that the
// synthesized SOA has its Minttl field set to DefaultBlockedTTL so that
// RFC 2308-compliant downstream caches negative-cache for the correct TTL.
func TestMakeBlockedResponse_NXDOMAIN_SOA_MinimumTTL(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "")

	if len(resp.Ns) == 0 {
		t.Fatal("expected SOA in Authority section")
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("Authority[0] type=%T, want *dns.SOA", resp.Ns[0])
	}
	if soa.Hdr.TTL != DefaultBlockedTTL {
		t.Errorf("SOA Hdr.TTL=%d, want %d", soa.Hdr.TTL, DefaultBlockedTTL)
	}
	if soa.Minttl != DefaultBlockedTTL {
		t.Errorf("SOA Minttl=%d, want %d", soa.Minttl, DefaultBlockedTTL)
	}
}

// TestMakeBlockedResponse_NXDOMAIN_SOA_OwnerMatchesQuery verifies that the
// synthesized SOA owner name matches the queried domain name.
func TestMakeBlockedResponse_NXDOMAIN_SOA_OwnerMatchesQuery(t *testing.T) {
	query := makeQuery("evil.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "")

	if len(resp.Ns) == 0 {
		t.Fatal("expected SOA in Authority section")
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("Authority[0] type=%T, want *dns.SOA", resp.Ns[0])
	}
	if soa.Hdr.Name != "evil.example.com." {
		t.Errorf("SOA owner=%q, want %q", soa.Hdr.Name, "evil.example.com.")
	}
}

// TestMakeBlockedResponse_NXDOMAIN_SOA_SyntheticNS verifies that the
// synthesized SOA uses the expected synthetic MNAME and MBOX values.
func TestMakeBlockedResponse_NXDOMAIN_SOA_SyntheticNS(t *testing.T) {
	query := makeQuery("blocked.example.com", dns.TypeA)
	resp := MakeBlockedResponse(query, ede15(BlockingModeNXDomain, DefaultBlockedTTL), "")

	if len(resp.Ns) == 0 {
		t.Fatal("expected SOA in Authority section")
	}
	soa, ok := resp.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("Authority[0] type=%T, want *dns.SOA", resp.Ns[0])
	}
	if soa.Ns != "ns.dnsieve.invalid." {
		t.Errorf("SOA MNAME=%q, want ns.dnsieve.invalid.", soa.Ns)
	}
	if soa.Mbox != "hostmaster.dnsieve.invalid." {
		t.Errorf("SOA MBOX=%q, want hostmaster.dnsieve.invalid.", soa.Mbox)
	}
}

// TestInspectResponse_FailureRcodes pins which replies are answers and which
// are server failures. Only NOERROR and NXDOMAIN answer the question, and
// REFUSED is a block signal; every other rcode says nothing about the name and
// must never be selected over another upstream's answer or cached.
func TestInspectResponse_FailureRcodes(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	answers := map[uint16]bool{dns.RcodeSuccess: true, dns.RcodeNameError: true, dns.RcodeRefused: true}
	for rcode := uint16(0); rcode <= 30; rcode++ {
		result := InspectResponse(makeReply(query, int(rcode)))
		if result.ServFail == answers[rcode] {
			t.Errorf("rcode %d (%s): ServFail=%v, want %v", rcode, dns.RcodeToString[rcode], result.ServFail, !answers[rcode])
		}
		if !answers[rcode] && (result.Blocked || result.NXDomain) {
			t.Errorf("rcode %d (%s): a failure must not also be a block or NXDOMAIN", rcode, dns.RcodeToString[rcode])
		}
	}
	if r := InspectResponse(makeReply(query, dns.RcodeRefused)); !r.Blocked {
		t.Error("REFUSED must stay a block signal")
	}
}

// TestInspectResponse_TruncatedOrWrongOpcodeIsFailure pins that an incomplete
// (TC=1) reply, or one with an opcode DNSieve never sends, is not an answer,
// even when it carries what looks like a block.
func TestInspectResponse_TruncatedOrWrongOpcodeIsFailure(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)

	tc := makeReply(query, dns.RcodeSuccess)
	tc.Truncated = true
	tc.Answer = append(tc.Answer, &dns.A{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60},
		A:   rdata.A{Addr: netip.AddrFrom4([4]byte{})},
	})
	if r := InspectResponse(tc); !r.ServFail || r.Blocked {
		t.Errorf("TC=1 reply: ServFail=%v Blocked=%v, want a failure, not a block", r.ServFail, r.Blocked)
	}

	op := makeReply(query, dns.RcodeSuccess)
	op.Opcode = dns.OpcodeNotify
	if r := InspectResponse(op); !r.ServFail {
		t.Error("a reply with opcode NOTIFY must be a failure")
	}
}

// =============================================================================
// Extended DNS Error (RFC 8914) block signals
// =============================================================================

func withEDE(msg *dns.Msg, code uint16) *dns.Msg {
	msg.UDPSize = blockedUDPSize
	msg.Pseudo = append(msg.Pseudo, &dns.EDE{InfoCode: code, ExtraText: "test"})
	return msg
}

func testSOA(zone string) *dns.SOA {
	return &dns.SOA{
		Hdr: dns.Header{Name: zone, Class: dns.ClassINET, TTL: 900},
		SOA: rdata.SOA{Ns: "ns1." + zone, Mbox: "admin." + zone, Minttl: 300},
	}
}

// The default signals on EDE-carrying replies seen from real resolvers.
func TestInspectResponse_DefaultEDE(t *testing.T) {
	aRecord := func(name, addr string) dns.RR {
		return &dns.A{
			Hdr: dns.Header{Name: name + ".", Class: dns.ClassINET, TTL: 60},
			A:   rdata.A{Addr: netip.MustParseAddr(addr)},
		}
	}
	type want struct{ blocked, servfail, nxdomain bool }
	tests := []struct {
		name  string
		qtype uint16
		rcode int
		soa   bool     // SOA in Authority
		ans   []dns.RR // answer records
		ede   []uint16 // EDE codes
		want  want
	}{
		// AdGuard DNS answers a blocked non-A/AAAA query with NODATA and
		// EDE 17; the EDE is the only block signal.
		{"NODATA+SOA+EDE 17 (AdGuard)", dns.TypeTXT, dns.RcodeSuccess, true, nil, []uint16{dns.ExtendedErrorFiltered}, want{blocked: true}},
		{"NODATA+SOA, no EDE", dns.TypeTXT, dns.RcodeSuccess, true, nil, nil, want{}},
		// An NXDOMAIN with a SOA would read as genuine; a block EDE
		// (e.g. Technitium's NxDomain blocking type) makes it a block.
		{"NXDOMAIN+SOA+EDE 15", dns.TypeA, dns.RcodeNameError, true, nil, []uint16{dns.ExtendedErrorBlocked}, want{blocked: true, nxdomain: true}},
		// A block-page IP sent with EDE 16/17 (Cloudflare 1.1.1.3 and others).
		{"block-page IP+EDE 16", dns.TypeA, dns.RcodeSuccess, false, []dns.RR{aRecord("q.example.com", "192.0.2.10")}, []uint16{dns.ExtendedErrorCensored}, want{blocked: true}},
		{"SERVFAIL+EDE 15", dns.TypeA, dns.RcodeServerFailure, false, nil, []uint16{dns.ExtendedErrorBlocked}, want{blocked: true}},
		{"SERVFAIL+EDE 16", dns.TypeA, dns.RcodeServerFailure, false, nil, []uint16{dns.ExtendedErrorCensored}, want{blocked: true}},
		{"SERVFAIL+EDE 17", dns.TypeA, dns.RcodeServerFailure, false, nil, []uint16{dns.ExtendedErrorFiltered}, want{blocked: true}},
		// EDE 18 refuses the client (an ACL): never a block.
		{"SERVFAIL+EDE 18", dns.TypeA, dns.RcodeServerFailure, false, nil, []uint16{dns.ExtendedErrorProhibited}, want{servfail: true}},
		{"NOERROR+EDE 18", dns.TypeA, dns.RcodeSuccess, false, []dns.RR{aRecord("q.example.com", "93.184.216.34")}, []uint16{dns.ExtendedErrorProhibited}, want{}},
		// Non-block EDE codes leave a SERVFAIL a failure.
		{"SERVFAIL+EDE 6", dns.TypeA, dns.RcodeServerFailure, false, nil, []uint16{dns.ExtendedErrorDNSBogus}, want{servfail: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := makeReply(makeQuery("q.example.com", tt.qtype), tt.rcode, tt.ans...)
			if tt.soa {
				resp.Ns = append(resp.Ns, testSOA("example.com."))
			}
			for _, code := range tt.ede {
				withEDE(resp, code)
			}
			r := InspectResponse(resp)
			got := want{r.Blocked, r.ServFail, r.NXDomain}
			if got != tt.want {
				t.Errorf("Blocked/ServFail/NXDomain=%+v, want %+v", got, tt.want)
			}
			if r.Rcode != tt.rcode {
				t.Errorf("Rcode=%d, want the raw rcode %d", r.Rcode, tt.rcode)
			}
		})
	}
}

// A signal matches whatever the rcode: with the default signals, EDE 15 on
// any rcode is a block.
func TestInspectResponse_BlockEDE_AnyRcode(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	for rcode := uint16(0); rcode <= 30; rcode++ {
		result := InspectResponse(withEDE(makeReply(query, int(rcode)), dns.ExtendedErrorBlocked))
		if !result.Blocked || result.ServFail || result.BlockSignal != "ede:15" {
			t.Errorf("rcode %d (%s)+EDE 15: Blocked=%v ServFail=%v signal=%q, want a block by ede:15",
				rcode, dns.RcodeToString[rcode], result.Blocked, result.ServFail, result.BlockSignal)
		}
	}
}

// TC=1 still makes a reply incomplete, even with a block EDE.
func TestInspectResponse_BlockEDE_Truncated_IsFailure(t *testing.T) {
	query := makeQuery("example.com", dns.TypeA)
	resp := withEDE(makeReply(query, dns.RcodeServerFailure), dns.ExtendedErrorBlocked)
	resp.Truncated = true
	if r := InspectResponse(resp); !r.ServFail || r.Blocked {
		t.Errorf("TC=1 SERVFAIL+EDE 15: ServFail=%v Blocked=%v, want a failure", r.ServFail, r.Blocked)
	}
}

// The EDE survives a wire round trip and is still read as a block.
func TestInspectResponse_BlockEDE_WireRoundTrip(t *testing.T) {
	query := makeQuery("ads.example.com", dns.TypeMX)
	resp := makeReply(query, dns.RcodeSuccess)
	resp.Ns = append(resp.Ns, testSOA("example.com."))
	withEDE(resp, dns.ExtendedErrorFiltered)
	if err := resp.Pack(); err != nil {
		t.Fatalf("Pack: %v", err)
	}

	_, result := InspectWireResponse(resp.Data)
	if !result.Blocked {
		t.Error("NODATA+EDE 17 should be blocked after a wire round trip")
	}
}
