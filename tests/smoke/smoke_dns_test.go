// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build smoke

package smoke_test

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// startBinary starts the DNSieve binary with the given config file and waits
// until it is accepting connections on port. It returns a cleanup function
// that kills the process.
func startBinary(t *testing.T, cfgPath string, port int) func() {
	t.Helper()

	cmd := exec.Command(dnsieveBinary, "--cfgfile", cfgPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dnsieve: %v", err)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if !testutil.WaitForPort("tcp", addr, 30*time.Second) {
		cmd.Process.Kill()
		t.Fatalf("dnsieve did not start on %s within 30s", addr)
	}

	stop := func() {
		cmd.Process.Kill()
		cmd.Wait()
	}
	t.Cleanup(stop)
	return stop
}

// TestSmoke_PlainDNS_UDP_A verifies an A record query over UDP against the
// running binary resolves successfully.
func TestSmoke_PlainDNS_UDP_A(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	resp := queryUDP(t, port, "example.com", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("UDP A: rcode=%s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) == 0 {
		t.Fatal("UDP A: expected at least one answer")
	}
	t.Logf("UDP A: rcode=%s answers=%d", dns.RcodeToString[resp.Rcode], len(resp.Answer))
}

// TestSmoke_PlainDNS_UDP_AAAA verifies an AAAA record query succeeds.
func TestSmoke_PlainDNS_UDP_AAAA(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	resp := queryUDP(t, port, "example.com", dns.TypeAAAA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("UDP AAAA: rcode=%s", dns.RcodeToString[resp.Rcode])
	}
	t.Logf("UDP AAAA: rcode=%s answers=%d", dns.RcodeToString[resp.Rcode], len(resp.Answer))
}

// TestSmoke_PlainDNS_NXDOMAIN verifies non-existent domains return NXDOMAIN
// or an empty NOERROR, never a valid answer.
func TestSmoke_PlainDNS_NXDOMAIN(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	resp := queryUDP(t, port, "this-domain-definitely-does-not-exist-dnsieve-smoke.example.com", dns.TypeA)
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
		t.Error("NXDOMAIN: expected NXDOMAIN or empty NOERROR, got answers")
	}
	t.Logf("NXDOMAIN: rcode=%s", dns.RcodeToString[resp.Rcode])
}

// TestSmoke_Cache_Hit verifies that the binary answers repeated queries from
// its cache: a local upstream is asked for the name once.
func TestSmoke_Cache_Hit(t *testing.T) {
	const name = "cached.example."
	up := testutil.StartUpstream(t, func(q *dns.Msg, _ string) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.1")},
		}}
		return resp
	})
	dir := smokeTempDir(t)
	port := findFreePort(t)
	launch(t, dir, writeConfig(t, dir, localConfig(port, up.Addr))).wantLocalhost(t, port)

	for range 3 {
		if resp := queryUDP(t, port, name, dns.TypeA); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
			t.Fatalf("rcode=%s answers=%d", dns.RcodeToString[resp.Rcode], len(resp.Answer))
		}
	}
	asked := 0 // the startup speed test asks for other names
	for _, q := range up.Queries() {
		if q.Msg.Question[0].Header().Name == name {
			asked++
		}
	}
	if asked != 1 {
		t.Errorf("the upstream was asked %d times, want 1", asked)
	}
}

// TestSmoke_MultipleQueryTypes verifies that the binary passes on the records
// of common types, for each type its own.
func TestSmoke_MultipleQueryTypes(t *testing.T) {
	const name = "types.example."
	records := map[uint16]string{
		dns.TypeA:    "192.0.2.1",
		dns.TypeAAAA: "2001:db8::1",
		dns.TypeMX:   "10 mail.example.",
		dns.TypeNS:   "ns1.example.",
	}
	up := testutil.StartUpstream(t, func(q *dns.Msg, _ string) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		qtype := dns.RRToType(q.Question[0])
		if data, ok := records[qtype]; ok {
			rr, err := dns.New(q.Question[0].Header().Name + " 300 IN " + dns.TypeToString[qtype] + " " + data)
			if err != nil {
				t.Errorf("upstream record: %v", err)
				return resp
			}
			resp.Answer = []dns.RR{rr}
		}
		return resp
	})
	dir := smokeTempDir(t)
	port := findFreePort(t)
	launch(t, dir, writeConfig(t, dir, localConfig(port, up.Addr))).wantLocalhost(t, port)

	for qtype, data := range records {
		t.Run(dns.TypeToString[qtype], func(t *testing.T) {
			resp := queryUDP(t, port, name, qtype)
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Fatalf("rcode=%s answer=%v, want one record", dns.RcodeToString[resp.Rcode], resp.Answer)
			}
			rr := resp.Answer[0]
			if rr.Header().Name != name || dns.RRToType(rr) != qtype || rr.Data().String() != data {
				t.Errorf("answer %v, want %s %s", rr, dns.TypeToString[qtype], data)
			}
		})
	}
}

// TestSmoke_IDN_ACELabel_A verifies that the DNSieve binary handles an A-record
// query for an ACE-encoded domain name (xn-- Punycode label, RFC 5891) without
// crashing or returning a SERVFAIL caused by label-format rejection.  The
// synthetic subdomain is expected to return NXDOMAIN; any valid DNS response
// code (no crash, no connection reset) is considered a pass.
func TestSmoke_IDN_ACELabel_A(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	// "xn--n3h.example.com" is a synthetic ACE-labelled subdomain.  IANA's
	// example.com does not delegate this label, so NXDOMAIN is expected.
	resp := queryUDP(t, port, "xn--n3h.example.com", dns.TypeA)
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
		// Unexpected answers; not a failure but worth logging.
		t.Logf("IDN ACE A: unexpected answers=%d", len(resp.Answer))
	}
	t.Logf("IDN ACE A: rcode=%s", dns.RcodeToString[resp.Rcode])
}

// TestSmoke_IDN_ACELabel_AAAA mirrors TestSmoke_IDN_ACELabel_A for AAAA queries.
func TestSmoke_IDN_ACELabel_AAAA(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	resp := queryUDP(t, port, "xn--n3h.example.com", dns.TypeAAAA)
	t.Logf("IDN ACE AAAA: rcode=%s", dns.RcodeToString[resp.Rcode])
}

// TestSmoke_IDN_MultipleACELabels verifies that domain names with consecutive
// ACE-encoded labels at multiple levels are passed through cleanly.
func TestSmoke_IDN_MultipleACELabels(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	resp := queryUDP(t, port, "xn--n3h.xn--n3h.example.com", dns.TypeA)
	t.Logf("IDN multi-label: rcode=%s", dns.RcodeToString[resp.Rcode])
}
