// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package speed

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

func speedSignals(t *testing.T, entries ...string) *dnsmsg.BlockSignals {
	t.Helper()
	s, err := dnsmsg.ParseBlockSignals(entries)
	if err != nil {
		t.Fatalf("ParseBlockSignals(%q): %v", entries, err)
	}
	return s
}

func speedRcodeResp(q *dns.Msg, rcode uint16, ede ...uint16) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	resp.Rcode = rcode
	for _, code := range ede {
		resp.UDPSize = 1232
		resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: code})
	}
	return resp
}

func speedAddrResp(q *dns.Msg, addr string) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 60},
		A:   rdata.A{Addr: netip.MustParseAddr(addr)},
	})
	return resp
}

// The speed test classifies a response with the upstream's own signals, the
// way the proxy does.
func TestClassifyDomainResult_BlockSignals(t *testing.T) {
	q := testutil.Query("x.example.com", dns.TypeA)
	tests := []struct {
		name       string
		signals    []string
		resp       *dns.Msg
		wantStatus string
		wantSignal string
	}{
		{"servfail+ede:18 matched", []string{"servfail+ede:18"}, speedRcodeResp(q, dns.RcodeServerFailure, 18), "BLOCKED", "servfail+ede:18"},
		{"ede:18 on REFUSED", []string{"ede:18"}, speedRcodeResp(q, dns.RcodeRefused, 18), "REFUSED", "ede:18"},
		{"refused matched", []string{"refused"}, speedRcodeResp(q, dns.RcodeRefused), "REFUSED", "refused"},
		{"unmatched REFUSED", []string{"ede:18"}, speedRcodeResp(q, dns.RcodeRefused), "RCODE5", ""},
		{"unmatched SERVFAIL+EDE 15", []string{"null_ip"}, speedRcodeResp(q, dns.RcodeServerFailure, 15), "SERVFAIL", ""},
		{"unmatched NXDOMAIN no SOA", []string{"refused"}, speedRcodeResp(q, dns.RcodeNameError), "NXDOMAIN", ""},
		{"nxdomain matched", []string{"nxdomain"}, speedRcodeResp(q, dns.RcodeNameError), "BLOCKED", "nxdomain"},
		{"none passes null IP", []string{"none"}, speedAddrResp(q, "0.0.0.0"), "OK", ""},
		{"block page IP", []string{"ip:185.228.168.254"}, speedAddrResp(q, "185.228.168.254"), "BLOCKED", "ip:185.228.168.254"},
		{"nodata matched", []string{"nodata"}, speedRcodeResp(q, dns.RcodeSuccess), "BLOCKED", "nodata"},
		{"rcode:formerr matched", []string{"rcode:formerr"}, speedRcodeResp(q, dns.RcodeFormatError), "BLOCKED", "rcode:formerr"},
		{"unmatched FORMERR", []string{"refused"}, speedRcodeResp(q, dns.RcodeFormatError), "RCODE1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dr := classifyDomainResult("x.example.com", tt.resp, time.Millisecond, speedSignals(t, tt.signals...))
			if dr.Status != tt.wantStatus || dr.BlockSignal != tt.wantSignal {
				t.Errorf("Status=%q BlockSignal=%q, want %q %q", dr.Status, dr.BlockSignal, tt.wantStatus, tt.wantSignal)
			}
		})
	}
}

// queryDomain counts by the upstream's signals: an unmatched REFUSED is a
// DNS error, a matched one a REFUSED block.
func TestQueryDomain_UsesServerBlockSignals(t *testing.T) {
	q := testutil.Query("x.example.com", dns.TypeA)

	r := &ServerResult{blockSignals: speedSignals(t, "ede:18")}
	queryDomainType(t.Context(), r, &mockSpeedClient{resp: speedRcodeResp(q, dns.RcodeRefused)}, "x.example.com", dns.TypeA)
	if r.DNSErrors != 1 || r.Refused != 0 || r.Blocked != 0 || r.SuccessCount != 0 {
		t.Errorf("unmatched REFUSED: DNSErrors=%d Refused=%d Blocked=%d Success=%d", r.DNSErrors, r.Refused, r.Blocked, r.SuccessCount)
	}

	r = &ServerResult{blockSignals: speedSignals(t, "refused")}
	queryDomainType(t.Context(), r, &mockSpeedClient{resp: speedRcodeResp(q, dns.RcodeRefused)}, "x.example.com", dns.TypeA)
	if r.Refused != 1 || r.SuccessCount != 1 || r.DomainResults[0].BlockSignal != "refused" {
		t.Errorf("matched REFUSED: Refused=%d Success=%d signal=%q", r.Refused, r.SuccessCount, r.DomainResults[0].BlockSignal)
	}

	r = &ServerResult{blockSignals: speedSignals(t, "servfail+ede:18")}
	queryDomainType(t.Context(), r, &mockSpeedClient{resp: speedRcodeResp(q, dns.RcodeServerFailure, 18)}, "x.example.com", dns.TypeA)
	if r.Blocked != 1 || r.DNSErrors != 0 {
		t.Errorf("servfail+ede:18: Blocked=%d DNSErrors=%d", r.Blocked, r.DNSErrors)
	}

	// No signals set: the default set applies.
	r = &ServerResult{}
	queryDomainType(t.Context(), r, &mockSpeedClient{resp: speedRcodeResp(q, dns.RcodeRefused)}, "x.example.com", dns.TypeA)
	if r.Refused != 1 {
		t.Errorf("default signals: Refused=%d, want 1", r.Refused)
	}
}

func TestTestServer_InvalidBlockSignals(t *testing.T) {
	srv := config.UpstreamServer{Address: "192.0.2.1:53", Protocol: "udp", BlockSignals: []string{"bogus"}}
	r := testServer(t.Context(), srv, config.ClientTLS{}, "", "auto", []Target{{Domain: "example.com", Types: []uint16{dns.TypeA}}})
	if r.TotalQueries != 0 {
		t.Errorf("TotalQueries=%d, want no queries with invalid block_signals", r.TotalQueries)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "invalid block_signals") || !strings.Contains(r.Errors[0], "bogus") {
		t.Errorf("Errors=%v, want an invalid block_signals error naming the entry", r.Errors)
	}
}

// End to end through a real UDP upstream: the configured signals decide.
func TestRunTests_BlockSignalsFromConfig(t *testing.T) {
	addr := startMockUDPServer(t, func(query *dns.Msg) *dns.Msg {
		resp := dnsmsg.NewReply(query)
		resp.Rcode = dns.RcodeServerFailure
		if query.UDPSize > 0 {
			resp.Pseudo = append(resp.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorProhibited})
		}
		return resp
	})
	cfg := &config.Config{
		Upstream: []config.UpstreamServer{
			{Address: addr, Protocol: "udp", BlockSignals: []string{"servfail+ede:18"}},
			{Address: addr, Protocol: "udp"},
		},
		UpstreamSettings: config.UpstreamSettings{TLS: noVerify},
	}
	results := runTests(t.Context(), cfg, []string{"x.example.com"})
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if dr := results[0].DomainResults[0]; dr.Status != "BLOCKED" || dr.BlockSignal != "servfail+ede:18" {
		t.Errorf("configured upstream: Status=%q signal=%q, want BLOCKED by servfail+ede:18", dr.Status, dr.BlockSignal)
	}
	if dr := results[1].DomainResults[0]; dr.Status != "SERVFAIL" || dr.BlockSignal != "" {
		t.Errorf("default upstream: Status=%q signal=%q, want SERVFAIL", dr.Status, dr.BlockSignal)
	}
}

func TestPrintDomainRow_ShowsBlockSignal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	printDomainRow(f, DomainResult{Domain: "x.example.com", Status: "BLOCKED", BlockSignal: "nxdomain_no_soa", EDECode: "17:Filtered", Latency: time.Millisecond}, minTypeWidth)
	printDomainRow(f, DomainResult{Domain: "y.example.com", Status: "OK", Latency: time.Millisecond}, minTypeWidth)
	f.Close()
	out, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(out), "\n")
	if !strings.Contains(lines[0], "BLOCKED") || !strings.Contains(lines[0], "(nxdomain_no_soa)") || !strings.Contains(lines[0], "17:Filtered") {
		t.Errorf("blocked row %q should show the status, the signal and the EDE", lines[0])
	}
	if strings.Contains(string(out), "()") {
		t.Errorf("a row without a signal must not print empty parentheses: %q", out)
	}
}
