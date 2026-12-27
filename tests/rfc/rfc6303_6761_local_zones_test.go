// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"context"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// -- Locally served zones and special-use names --
//
// RFC 6303 (Locally Served DNS Zones), RFC 6761 (Special-Use Domain Names),
// RFC 6762 s22.1 (local), RFC 7686 (onion), RFC 7793 (100.64/10 reverse),
// RFC 8375 (home.arpa), RFC 9462 s6.4 (resolver.arpa), RFC 9665 (service.arpa).
//
// The fake upstream counts its queries, so each test can show a name was, or
// was not, sent upstream.

// rfc6303 holds RFC 6303 section 3's SOA values for an empty zone.
var rfc6303 = struct {
	rname                                   string
	serial, refresh, retry, expire, minimum uint32
	ttl                                     uint32
}{"nobody.invalid.", 1, 3600, 1200, 604800, 10800, 10800}

// startLocalProxy starts DNSieve in front of a fresh fake upstream; edit
// adjusts the config.
func startLocalProxy(t *testing.T, edit func(*config.Config)) (string, *fakeUpstream) {
	t.Helper()
	up := startFakeUpstream(t)
	return startStaleProxy(t, up, edit), up
}

// askOver sends one query over network ("udp" or "tcp") with EDNS.
func askOver(t *testing.T, network, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	q := makeQuery(name, qtype)
	q.RecursionDesired = true
	q.UDPSize = 1232
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, _, err := new(dns.Client).Exchange(ctx, q, network, addr)
	if err != nil {
		t.Fatalf("%s %s over %s: %v", name, dns.TypeToString[qtype], network, err)
	}
	if resp.ID != q.ID {
		t.Fatalf("%s: reply ID %d, want %d", name, resp.ID, q.ID)
	}
	return resp
}

func askLocal(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	return askOver(t, "udp", addr, name, qtype)
}

// wantNoUpstream fails when the fake upstream was asked anything.
func wantNoUpstream(t *testing.T, up *fakeUpstream) {
	t.Helper()
	if n := up.calls.Load(); n != 0 {
		t.Errorf("the upstream was queried %d times; a locally served name must never be forwarded", n)
	}
}

// wantForwarded fails unless the fake upstream was asked.
func wantForwarded(t *testing.T, up *fakeUpstream, what string) {
	t.Helper()
	if up.calls.Load() == 0 {
		t.Errorf("%s was not sent upstream; it must be resolved normally", what)
	}
}

// wantAuthNegative checks an authoritative negative answer (rcode NXDOMAIN or
// NOERROR/NODATA) carrying zone's RFC 6303 SOA, whose MINIMUM sets the
// negative cache TTL (RFC 2308 s5).
func wantAuthNegative(t *testing.T, r *dns.Msg, rcode int, zone string) {
	t.Helper()
	if int(r.Rcode) != rcode || len(r.Answer) != 0 {
		t.Errorf("rcode %s with %d answers, want %s and none", dns.RcodeToString[r.Rcode], len(r.Answer), dns.RcodeToString[uint16(rcode)])
	}
	if !r.Authoritative || !r.RecursionAvailable || r.Security {
		t.Errorf("flags aa=%v ra=%v ad=%v, want aa=1 ra=1 ad=0", r.Authoritative, r.RecursionAvailable, r.Security)
	}
	if len(r.Ns) != 1 {
		t.Fatalf("authority section %v, want the zone's SOA", r.Ns)
	}
	soa, ok := r.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("authority %T, want SOA", r.Ns[0])
	}
	if soa.Hdr.Name != zone || soa.Ns != zone || soa.Mbox != rfc6303.rname || soa.Serial != rfc6303.serial ||
		soa.Refresh != rfc6303.refresh || soa.Retry != rfc6303.retry || soa.Expire != rfc6303.expire ||
		soa.Minttl != rfc6303.minimum || soa.Hdr.TTL != rfc6303.ttl {
		t.Errorf("SOA %v does not match RFC 6303 s3 for zone %s", soa, zone)
	}
}

// RFC 6303 s3/s4: names in the registry's reverse zones get an
// authoritative NXDOMAIN with the zone's SOA, without leaving DNSieve.
func TestRFC6303_S3_ReverseZonesNXDOMAIN(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	for name, zone := range map[string]string{
		"1.1.168.192.in-addr.arpa.":   "168.192.in-addr.arpa.",     // RFC 1918
		"4.3.2.10.in-addr.arpa.":      "10.in-addr.arpa.",          // RFC 1918
		"9.9.20.172.in-addr.arpa.":    "20.172.in-addr.arpa.",      // RFC 1918
		"1.0.0.127.in-addr.arpa.":     "127.in-addr.arpa.",         // loopback
		"7.7.254.169.in-addr.arpa.":   "254.169.in-addr.arpa.",     // link local
		"1.2.0.192.in-addr.arpa.":     "2.0.192.in-addr.arpa.",     // TEST-NET-1
		"5.5.64.100.in-addr.arpa.":    "64.100.in-addr.arpa.",      // RFC 7793
		"5.5.127.100.in-addr.arpa.":   "127.100.in-addr.arpa.",     // RFC 7793
		"1.0.0.0.d.f.ip6.arpa.":       "d.f.ip6.arpa.",             // ULA
		"1.0.0.0.0.8.e.f.ip6.arpa.":   "8.e.f.ip6.arpa.",           // link local
		"1.8.b.d.0.1.0.0.2.ip6.arpa.": "8.b.d.0.1.0.0.2.ip6.arpa.", // documentation
	} {
		wantAuthNegative(t, askLocal(t, addr, name, dns.TypePTR), dns.RcodeNameError, zone)
	}
	wantNoUpstream(t, up)
}

// RFC 6303 s3: at a zone apex, SOA and NS queries are answered, and any
// other type gets NODATA.
func TestRFC6303_S3_ApexAnswers(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	const zone = "168.192.in-addr.arpa."

	r := askLocal(t, addr, zone, dns.TypeSOA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !r.Authoritative {
		t.Fatalf("apex SOA: %v", r)
	}
	if soa, ok := r.Answer[0].(*dns.SOA); !ok || soa.Ns != zone || soa.Mbox != rfc6303.rname {
		t.Errorf("apex SOA record %v", r.Answer[0])
	}

	r = askLocal(t, addr, zone, dns.TypeNS)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("apex NS: %v", r)
	}
	if ns, ok := r.Answer[0].(*dns.NS); !ok || ns.Ns != zone {
		t.Errorf("apex NS record %v: RFC 6303 s3 recommends the zone's own name", r.Answer[0])
	}

	wantAuthNegative(t, askLocal(t, addr, zone, dns.TypeA), dns.RcodeSuccess, zone)
	wantNoUpstream(t, up)
}

// RFC 6303 s3: "MUST provide a mechanism to disable this new behaviour,
// and SHOULD allow this decision on a zone-by-zone basis."
func TestRFC6303_S3_Disable(t *testing.T) {
	addr, up := startLocalProxy(t, func(c *config.Config) { c.LocalZones.Enabled = false })
	askLocal(t, addr, "1.1.168.192.in-addr.arpa.", dns.TypePTR)
	wantForwarded(t, up, "a reverse lookup with local_zones disabled")

	addr, up = startLocalProxy(t, func(c *config.Config) { c.LocalZones.Exclude = []string{"168.192.in-addr.arpa"} })
	askLocal(t, addr, "1.1.168.192.in-addr.arpa.", dns.TypePTR)
	wantForwarded(t, up, "a name in an excluded zone")
	before := up.calls.Load()
	askLocal(t, addr, "1.1.1.10.in-addr.arpa.", dns.TypePTR)
	if up.calls.Load() != before {
		t.Error("only the excluded zone may be forwarded; 10.in-addr.arpa was too")
	}
}

// RFC 6761 s6.3: localhost and names under it resolve to the loopback
// address for address queries, and get a negative answer for other types.
func TestRFC6761_S6_3_Localhost(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	for _, name := range []string{"localhost.", "dev.app.localhost."} {
		r := askLocal(t, addr, name, dns.TypeA)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.A).Addr.String() != "127.0.0.1" {
			t.Errorf("%s A: %v, want 127.0.0.1", name, r.Answer)
		}
		r = askLocal(t, addr, name, dns.TypeAAAA)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.AAAA).Addr.String() != "::1" {
			t.Errorf("%s AAAA: %v, want ::1", name, r.Answer)
		}
		wantAuthNegative(t, askLocal(t, addr, name, dns.TypeTXT), dns.RcodeSuccess, "localhost.")
	}
	// The same over TCP.
	if r := askOver(t, "tcp", addr, "localhost.", dns.TypeA); len(r.Answer) != 1 {
		t.Errorf("localhost over TCP: %v", r)
	}
	wantNoUpstream(t, up)
}

// RFC 6761 s6.2 (test) and s6.4 (invalid): NXDOMAIN, never forwarded; s6.2
// asks for an option to resolve test names upstream instead.
func TestRFC6761_S6_2_S6_4_TestAndInvalid(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	wantAuthNegative(t, askLocal(t, addr, "foo.invalid.", dns.TypeA), dns.RcodeNameError, "invalid.")
	wantAuthNegative(t, askLocal(t, addr, "invalid.", dns.TypeA), dns.RcodeNameError, "invalid.")
	wantAuthNegative(t, askLocal(t, addr, "www.test.", dns.TypeAAAA), dns.RcodeNameError, "test.")
	wantNoUpstream(t, up)

	addr, up = startLocalProxy(t, func(c *config.Config) { c.LocalZones.Exclude = []string{"test"} })
	askLocal(t, addr, "www.test.", dns.TypeA)
	wantForwarded(t, up, "a test name with test excluded")
}

// RFC 6761 s6.5: example names are not special and are resolved normally.
func TestRFC6761_S6_5_ExampleResolvedNormally(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	r := askLocal(t, addr, "www.example.com.", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Errorf("www.example.com: %v", r)
	}
	wantForwarded(t, up, "www.example.com")
}

// RFC 6762 s22.1: names under local (and the link-local reverse zones)
// get NXDOMAIN from caching servers.
func TestRFC6762_S22_1_Local(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	wantAuthNegative(t, askLocal(t, addr, "printer.local.", dns.TypeA), dns.RcodeNameError, "local.")
	wantAuthNegative(t, askLocal(t, addr, "local.", dns.TypeSOA), dns.RcodeNameError, "local.")
	wantAuthNegative(t, askLocal(t, addr, "1.0.254.169.in-addr.arpa.", dns.TypePTR), dns.RcodeNameError, "254.169.in-addr.arpa.")
	wantNoUpstream(t, up)
}

// RFC 7686 s2: caching servers "MUST generate NXDOMAIN for all such
// queries" under onion.
func TestRFC7686_S2_Onion(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT, dns.TypeDS} {
		wantAuthNegative(t, askLocal(t, addr, "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion.", qtype), dns.RcodeNameError, "onion.")
	}
	wantNoUpstream(t, up)
}

// RFC 8375 s4: home.arpa is an RFC 6303 locally served zone unless
// configured otherwise, but a DS query must get the correct answer, which
// lives in the parent zone: it is resolved normally. s4 also requires a way
// to forward home.arpa, given by excluding it.
func TestRFC8375_S4_HomeArpa(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	wantAuthNegative(t, askLocal(t, addr, "router.home.arpa.", dns.TypeA), dns.RcodeNameError, "home.arpa.")
	wantNoUpstream(t, up)
	askLocal(t, addr, "home.arpa.", dns.TypeDS)
	wantForwarded(t, up, "the home.arpa DS query")

	addr, up = startLocalProxy(t, func(c *config.Config) { c.LocalZones.Exclude = []string{"home.arpa."} })
	askLocal(t, addr, "router.home.arpa.", dns.TypeA)
	wantForwarded(t, up, "home.arpa with home.arpa excluded")
}

// RFC 9665 s8.4: service.arpa is handled as home.arpa is.
func TestRFC9665_S8_4_ServiceArpa(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	wantAuthNegative(t, askLocal(t, addr, "_ipp._tcp.default.service.arpa.", dns.TypePTR), dns.RcodeNameError, "service.arpa.")
	r := askLocal(t, addr, "service.arpa.", dns.TypeNS)
	if len(r.Answer) != 1 {
		t.Errorf("service.arpa NS must be answered locally, not forwarded: %v", r)
	}
	wantNoUpstream(t, up)
}

// RFC 9462 s6.1 and s6.4: resolver.arpa is not forwarded, and every query
// other than DDR's SVCB gets NODATA, whether DDR is on or off.
func TestRFC9462_S6_4_ResolverArpa(t *testing.T) {
	for _, ddr := range []bool{false, true} {
		addr, up := startLocalProxy(t, func(c *config.Config) { c.DDR.Enabled = ddr })
		wantAuthNegative(t, askLocal(t, addr, "_dns.resolver.arpa.", dns.TypeA), dns.RcodeSuccess, "resolver.arpa.")
		wantAuthNegative(t, askLocal(t, addr, "other.resolver.arpa.", dns.TypeAAAA), dns.RcodeSuccess, "resolver.arpa.")
		r := askLocal(t, addr, "_dns.resolver.arpa.", dns.TypeSVCB)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			// No DoT or DoH listener: nothing to advertise, so NODATA
			// (RFC 9462 s4) whether DDR or the local zone answered.
			t.Errorf("ddr=%v: _dns.resolver.arpa SVCB with no encrypted listener: %v", ddr, r)
		}
		wantNoUpstream(t, up)
	}
}

// RFC 9462 s4: the target is the configured name, never "." or
// resolver.arpa, and its addresses are in the additional section. With no name
// configured the answer is NODATA.
func TestRFC9462_S4_TargetName(t *testing.T) {
	for _, hostname := range []string{"dns.example.net", ""} {
		addr, up := startLocalProxy(t, func(c *config.Config) {
			cert := testutil.SelfSignedCert(t)
			c.DDR = config.DDRConfig{Enabled: true, Hostname: hostname}
			c.Downstream.DoT.Enabled = true
			c.Downstream.DoT.ListenAddresses = []string{"127.0.0.1"}
			c.Downstream.DoT.Port = testutil.FreePort(t)
			c.Downstream.TLS.CertBase64, c.Downstream.TLS.KeyBase64 = cert.CertB64, cert.KeyB64
		})
		if hostname == "" {
			wantAuthNegative(t, askLocal(t, addr, "_dns.resolver.arpa.", dns.TypeSVCB), dns.RcodeSuccess, "resolver.arpa.")
			wantNoUpstream(t, up)
			continue
		}
		r := askLocal(t, addr, "_dns.resolver.arpa.", dns.TypeSVCB)
		if len(r.Answer) != 1 || r.Answer[0].(*dns.SVCB).Target != "dns.example.net." {
			t.Fatalf("want one record for dns.example.net., got %v", r)
		}
		var a bool
		for _, rr := range r.Extra {
			a = a || dns.RRToType(rr) == dns.TypeA && rr.Header().Name == "dns.example.net."
		}
		if !a {
			t.Errorf("no A record for the target in the additional section: %v", r)
		}
	}
}

// RFC 9476 s3.2 (alt) and RFC 8880 s7 (ipv4only.arpa for a resolver that
// is not DNS64): caching servers do not treat these names as special.
func TestRFC9476_RFC8880_NotSpecial(t *testing.T) {
	addr, up := startLocalProxy(t, nil)
	askLocal(t, addr, "name.alt.", dns.TypeA)
	wantForwarded(t, up, "an alt name")
	before := up.calls.Load()
	askLocal(t, addr, "ipv4only.arpa.", dns.TypeA)
	if up.calls.Load() == before {
		t.Error("ipv4only.arpa must be resolved normally")
	}
}
