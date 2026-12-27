// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package speed

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

func TestParseTargets_Valid(t *testing.T) {
	tests := []struct {
		name     string
		entries  []string
		ipFamily string
		want     []Target
	}{
		{"no types: A and AAAA", []string{"example.com"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeA, dns.TypeAAAA}}}},
		{"no types, empty family", []string{"example.com"}, "",
			[]Target{{"example.com", []uint16{dns.TypeA, dns.TypeAAAA}}}},
		{"no types, ipv4 only", []string{"example.com"}, "ipv4",
			[]Target{{"example.com", []uint16{dns.TypeA}}}},
		{"no types, ipv6 only", []string{"example.com"}, "ipv6",
			[]Target{{"example.com", []uint16{dns.TypeAAAA}}}},
		{"explicit types ignore the family", []string{"example.com/AAAA"}, "ipv4",
			[]Target{{"example.com", []uint16{dns.TypeAAAA}}}},
		{"one type", []string{"example.com/SOA"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeSOA}}}},
		{"several types keep their order", []string{"example.com/TXT+NS+MX"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeTXT, dns.TypeNS, dns.TypeMX}}}},
		{"case-insensitive", []string{"example.com/txt+Ns+https"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeTXT, dns.TypeNS, dns.TypeHTTPS}}}},
		{"spaces trimmed", []string{" example.com / TXT + NS "}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeTXT, dns.TypeNS}}}},
		{"duplicates dropped", []string{"example.com/A+a+TYPE1+AAAA"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeA, dns.TypeAAAA}}}},
		{"RFC 3597 numeric type", []string{"example.com/TYPE65"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeHTTPS}}}},
		{"unassigned numeric type", []string{"example.com/TYPE65280"}, "auto",
			[]Target{{"example.com", []uint16{65280}}}},
		{"ANY allowed", []string{"example.com/ANY"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeANY}}}},
		{"DNSSEC types", []string{"example.com/DNSKEY+DS"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeDNSKEY, dns.TypeDS}}}},
		{"PTR name", []string{"1.0.0.127.in-addr.arpa/PTR"}, "auto",
			[]Target{{"1.0.0.127.in-addr.arpa", []uint16{dns.TypePTR}}}},
		{"trailing dot kept", []string{"example.com./NS"}, "auto",
			[]Target{{"example.com.", []uint16{dns.TypeNS}}}},
		{"root", []string{"./NS"}, "auto",
			[]Target{{".", []uint16{dns.TypeNS}}}},
		{"mixed entries", []string{"example.com/TXT+NS", "isitblocked.org"}, "auto",
			[]Target{
				{"example.com", []uint16{dns.TypeTXT, dns.TypeNS}},
				{"isitblocked.org", []uint16{dns.TypeA, dns.TypeAAAA}},
			}},
		{"same domain twice is two targets", []string{"example.com/A", "example.com/TXT"}, "auto",
			[]Target{{"example.com", []uint16{dns.TypeA}}, {"example.com", []uint16{dns.TypeTXT}}}},
		{"IDN domain queried as punycode", []string{"m\u00fcnchen.example/MX"}, "auto",
			[]Target{{"xn--mnchen-3ya.example", []uint16{dns.TypeMX}}}},
		{"underscore names kept", []string{"_dmarc.example.com/TXT", "_sip._tcp.example.com/SRV"}, "auto",
			[]Target{{"_dmarc.example.com", []uint16{dns.TypeTXT}}, {"_sip._tcp.example.com", []uint16{dns.TypeSRV}}}},
		{"single-label name that is not a type", []string{"localhost"}, "auto",
			[]Target{{"localhost", []uint16{dns.TypeA, dns.TypeAAAA}}}},
		{"no entries", nil, "auto", []Target{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseTargets(tt.entries, tt.ipFamily)
			if err != nil {
				t.Fatalf("ParseTargets(%q): %v", tt.entries, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d targets %v, want %v", len(got), got, tt.want)
			}
			for i := range got {
				if got[i].Domain != tt.want[i].Domain || !slices.Equal(got[i].Types, tt.want[i].Types) {
					t.Errorf("target[%d]=%+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestParseTargets_Invalid(t *testing.T) {
	tests := []struct {
		entry   string
		wantErr string
	}{
		{"/TXT", "missing domain"},
		{" /TXT", "missing domain"},
		{"example.com/", `no record type after "/"`},
		{"example.com/ ", `no record type after "/"`},
		// "example.com/TXT,NS" is split on the comma, leaving "NS" alone.
		{"NS", "looks like a record type"},
		{"txt", "looks like a record type"},
		{"bad\u00ad\u200d.example", "invalid internationalized domain"},
		// Ignorable code points map to nothing, leaving an empty name or label.
		{"\U000E01B5", "invalid internationalized domain"},
		{"\U000E01B5/TXT", "invalid internationalized domain"},
		{"\U000E01B5.example", "invalid internationalized domain"},
		{"a.\u00ad.example", "invalid internationalized domain"},
		{"a..example", "empty label"},
		{".example", "empty label"},
		{"example.com/TXT+", "empty record type"},
		{"example.com/+TXT", "empty record type"},
		{"example.com/TXT++NS", "empty record type"},
		{"example.com/TXT/NS", `more than one "/"`},
		{"example.com/TXT,NS", "unknown record type"},
		{"example.com/BOGUS", `unknown record type "BOGUS"`},
		{"example.com/TYPE", "unknown record type"},
		{"example.com/TYPE-1", "unknown record type"},
		{"example.com/TYPE65536", "unknown record type"},
		{"example.com/TYPEx", "unknown record type"},
		{"example.com/1", "unknown record type"},
		{"example.com/TYPE0", "TYPE0 cannot be queried"},
		{"example.com/OPT", "OPT cannot be queried"},
		{"example.com/TYPE41", "OPT cannot be queried"},
		{"example.com/AXFR", "AXFR cannot be queried"},
		{"example.com/IXFR", "IXFR cannot be queried"},
		{"example.com/TSIG", "TSIG cannot be queried"},
		{"example.com/TKEY", "TKEY cannot be queried"},
		{"example.com/A+AXFR", "AXFR cannot be queried"},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			_, err := ParseTargets([]string{tt.entry}, "auto")
			if err == nil {
				t.Fatalf("ParseTargets(%q) succeeded, want an error", tt.entry)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q, want it to contain %q", err, tt.wantErr)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%q", tt.entry)) {
				t.Errorf("error %q should quote the entry", err)
			}
		})
	}
}

// Every bad entry is reported at once, and no targets are returned.
func TestParseTargets_ReportsAllErrors(t *testing.T) {
	got, err := ParseTargets([]string{"ok.example/TXT", "a.example/BOGUS", "b.example/OPT"}, "auto")
	if err == nil || got != nil {
		t.Fatalf("got %v, %v; want nil and an error", got, err)
	}
	for _, frag := range []string{"a.example/BOGUS", "b.example/OPT"} {
		if !strings.Contains(err.Error(), frag) {
			t.Errorf("error %q should mention %q", err, frag)
		}
	}
	if strings.Contains(err.Error(), "ok.example") {
		t.Errorf("error %q should not mention the valid entry", err)
	}
}

func TestTargetString(t *testing.T) {
	tg := Target{Domain: "example.com", Types: []uint16{dns.TypeTXT, dns.TypeNS, 65280}}
	if got, want := tg.String(), "example.com (TXT, NS, TYPE65280)"; got != want {
		t.Errorf("String()=%q, want %q", got, want)
	}
}

func TestQueryCount(t *testing.T) {
	targets := []Target{
		{"a.example", []uint16{dns.TypeA, dns.TypeAAAA}},
		{"b.example", []uint16{dns.TypeTXT}},
	}
	if got := queryCount(targets); got != 3 {
		t.Errorf("queryCount=%d, want 3", got)
	}
}

// Every name dnsutil.TypeToString prints parses back to the same type, so a type shown
// in the output can be pasted into --speed.
func TestQtypeName_RoundTrip(t *testing.T) {
	for qt := range dns.TypeToString {
		switch qt {
		case dns.TypeNone, dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeIXFR, dns.TypeAXFR:
			continue
		}
		got, err := parseQueryType(dnsutil.TypeToString(qt))
		if err != nil || got != qt {
			t.Errorf("parseQueryType(%q)=%d, %v; want %d", dnsutil.TypeToString(qt), got, err, qt)
		}
	}
}

func FuzzParseTargets(f *testing.F) {
	for _, s := range []string{"example.com", "example.com/TXT+NS", "a/b/c", "/", "x/TYPE65535", "x/+", "x/TYPE00065"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, entry string) {
		targets, err := ParseTargets([]string{entry}, "auto")
		if err != nil {
			return
		}
		if len(targets) != 1 || targets[0].Domain == "" || len(targets[0].Types) == 0 {
			t.Fatalf("ParseTargets(%q)=%v: want one target with a domain and types", entry, targets)
		}
		for _, qt := range targets[0].Types {
			switch qt {
			case dns.TypeNone, dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeIXFR, dns.TypeAXFR:
				t.Fatalf("ParseTargets(%q) accepted reserved type %d", entry, qt)
			}
		}
	})
}

// --- querying ---

func typedResp(q *dns.Msg, rrs ...dns.RR) *dns.Msg {
	resp := dnsmsg.NewReply(q)
	resp.Answer = append(resp.Answer, rrs...)
	return resp
}

func rrHdr(name string) dns.Header {
	return dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 60}
}

func TestQueryDomainType_SendsTypeAndRecordsAnswers(t *testing.T) {
	q := new(dns.Msg)
	dnsutil.SetQuestion(q, "example.com.", dns.TypeMX)
	resp := typedResp(q,
		&dns.MX{Hdr: rrHdr("example.com"), MX: rdata.MX{Preference: 10, Mx: "mail.example.com."}},
		&dns.MX{Hdr: rrHdr("example.com"), MX: rdata.MX{Preference: 20, Mx: "backup.example.com."}},
	)
	client := &recordingMockClient{inner: mockSpeedClient{resp: resp}}
	r := &ServerResult{}
	queryDomainType(t.Context(), r, client, "example.com", dns.TypeMX)

	if got := client.lastQuery.Question[0]; dns.RRToType(got) != dns.TypeMX {
		t.Errorf("sent qtype %d, want MX", dns.RRToType(got))
	}
	if client.lastQuery.UDPSize == 0 {
		t.Error("the query should carry EDNS0 so EDE comes back")
	}
	if r.TotalQueries != 1 || r.SuccessCount != 1 {
		t.Errorf("TotalQueries=%d SuccessCount=%d, want 1 and 1", r.TotalQueries, r.SuccessCount)
	}
	dr := r.DomainResults[0]
	if dr.QType != dns.TypeMX || dr.Status != "OK" {
		t.Errorf("QType=%d Status=%q, want MX OK", dr.QType, dr.Status)
	}
	want := []string{"MX 10 mail.example.com.", "MX 20 backup.example.com."}
	if !slices.Equal(dr.Answers, want) {
		t.Errorf("Answers=%q, want %q", dr.Answers, want)
	}
	if dr.ResolvedIPs != nil {
		t.Errorf("ResolvedIPs=%v, want none for MX", dr.ResolvedIPs)
	}
}

// A and AAAA answers stay on the Resolved IPs line, as before.
func TestQueryDomainType_AddressTypesHaveNoAnswerLines(t *testing.T) {
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := testutil.Query("example.com", dns.TypeA)
		r := &ServerResult{}
		queryDomainType(t.Context(), r, &mockSpeedClient{resp: speedAddrResp(q, "192.0.2.1")}, "example.com", qt)
		dr := r.DomainResults[0]
		if dr.QType != qt || dr.Answers != nil || len(dr.ResolvedIPs) != 1 {
			t.Errorf("%s: QType=%d Answers=%v ResolvedIPs=%v", dnsutil.TypeToString(qt), dr.QType, dr.Answers, dr.ResolvedIPs)
		}
	}
}

// A type the name has no records for is NODATA, which counts as a response.
func TestQueryDomainType_NoData(t *testing.T) {
	q := new(dns.Msg)
	dnsutil.SetQuestion(q, "example.com.", dns.TypeCAA)
	r := &ServerResult{}
	queryDomainType(t.Context(), r, &mockSpeedClient{resp: typedResp(q)}, "example.com", dns.TypeCAA)
	dr := r.DomainResults[0]
	if dr.Status != "NODATA" || dr.Answers != nil || r.SuccessCount != 1 {
		t.Errorf("Status=%q Answers=%v Success=%d, want NODATA, none, 1", dr.Status, dr.Answers, r.SuccessCount)
	}
}

// Block signals apply to every record type, e.g. Cloudflare's REFUSED for a
// blocked name's TXT query.
func TestQueryDomainType_BlockSignalsApplyToAnyType(t *testing.T) {
	q := new(dns.Msg)
	dnsutil.SetQuestion(q, "blocked.example.com.", dns.TypeTXT)
	r := &ServerResult{blockSignals: speedSignals(t, "refused")}
	queryDomainType(t.Context(), r, &mockSpeedClient{resp: speedRcodeResp(q, dns.RcodeRefused)}, "blocked.example.com", dns.TypeTXT)
	dr := r.DomainResults[0]
	if dr.Status != "REFUSED" || dr.BlockSignal != "refused" || dr.QType != dns.TypeTXT {
		t.Errorf("Status=%q signal=%q QType=%d", dr.Status, dr.BlockSignal, dr.QType)
	}
}

func TestQueryDomainType_ErrorKeepsType(t *testing.T) {
	r := &ServerResult{}
	queryDomainType(t.Context(), r, &mockSpeedClient{err: &testError{"connection refused"}}, "example.com", dns.TypeNS)
	dr := r.DomainResults[0]
	if dr.QType != dns.TypeNS || dr.Status != "CONN_ERR" {
		t.Errorf("QType=%d Status=%q, want NS CONN_ERR", dr.QType, dr.Status)
	}
}

func TestExtractAnswerRecords(t *testing.T) {
	q := new(dns.Msg)
	dnsutil.SetQuestion(q, "example.com.", dns.TypeTXT)

	long := strings.Repeat("x", 200)
	resp := typedResp(q,
		&dns.CNAME{Hdr: rrHdr("example.com"), CNAME: rdata.CNAME{Target: "t.example.net."}},
		&dns.TXT{Hdr: rrHdr("t.example.net"), TXT: rdata.TXT{Txt: []string{"v=spf1 -all"}}},
		&dns.TXT{Hdr: rrHdr("t.example.net"), TXT: rdata.TXT{Txt: []string{long}}},
	)
	got := extractAnswerRecords(resp)
	if len(got) != 3 {
		t.Fatalf("got %d lines %q, want 3", len(got), got)
	}
	if got[0] != "CNAME t.example.net." {
		t.Errorf("line 0=%q", got[0])
	}
	if got[1] != `TXT "v=spf1 -all"` {
		t.Errorf("line 1=%q", got[1])
	}
	if len(got[2]) != maxAnswerLen || !strings.HasSuffix(got[2], "...") || !strings.HasPrefix(got[2], `TXT "xxx`) {
		t.Errorf("long line not truncated to %d chars: %q", maxAnswerLen, got[2])
	}

	if extractAnswerRecords(typedResp(q)) != nil {
		t.Error("an empty answer section should give nil")
	}
}

func TestExtractAnswerRecords_CapsLineCount(t *testing.T) {
	q := new(dns.Msg)
	dnsutil.SetQuestion(q, "example.com.", dns.TypeNS)
	var rrs []dns.RR
	for i := range maxAnswerLines + 3 {
		rrs = append(rrs, &dns.NS{Hdr: rrHdr("example.com"), NS: rdata.NS{Ns: fmt.Sprintf("ns%d.example.com.", i)}})
	}
	got := extractAnswerRecords(typedResp(q, rrs...))
	if len(got) != maxAnswerLines+1 {
		t.Fatalf("got %d lines, want %d", len(got), maxAnswerLines+1)
	}
	if got[maxAnswerLines] != "(3 more)" {
		t.Errorf("last line=%q, want (3 more)", got[maxAnswerLines])
	}
}

// --- output ---

func TestTypeAverages(t *testing.T) {
	ms := time.Millisecond
	tests := []struct {
		name    string
		results []DomainResult
		want    string
	}{
		{"single type", []DomainResult{
			{QType: dns.TypeA, Status: "OK", Latency: 10 * ms},
			{QType: dns.TypeA, Status: "OK", Latency: 20 * ms},
		}, ""},
		{"first-seen order, failures excluded", []DomainResult{
			{QType: dns.TypeTXT, Status: "OK", Latency: 30 * ms},
			{QType: dns.TypeA, Status: "OK", Latency: 10 * ms},
			{QType: dns.TypeA, Status: "BLOCKED", Latency: 20 * ms},
			{QType: dns.TypeTXT, Status: "SERVFAIL", Latency: 900 * ms},
			{QType: dns.TypeTXT, Status: "CONN_ERR"},
		}, "TXT 30ms, A 15ms"},
		{"type with no responses", []DomainResult{
			{QType: dns.TypeA, Status: "OK", Latency: 10 * ms},
			{QType: dns.TypeNS, Status: "ERROR"},
		}, "A 10ms, NS --"},
		{"none", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := typeAverages(tt.results); got != tt.want {
				t.Errorf("typeAverages=%q, want %q", got, tt.want)
			}
		})
	}
}

func TestPrintDomainResults_TypeColumnAndAnswers(t *testing.T) {
	results := []DomainResult{
		{Domain: "example.com", QType: dns.TypeA, Status: "OK", Latency: 5 * time.Millisecond, ResolvedIPs: []string{"192.0.2.1"}},
		{Domain: "example.com", QType: dns.TypeTXT, Status: "OK", Latency: 6 * time.Millisecond, Answers: []string{`TXT "v=spf1 -all"`}},
		{Domain: "example.com", QType: dns.TypeNS, Status: "CONN_ERR"},
	}
	got := captureFile(t, func(f *os.File) { printDomainResults(f, results) })
	lines := strings.Split(got, "\n")

	header := lines[1]
	typeCol := strings.Index(header, "Type")
	latCol := strings.Index(header, "Latency")
	if typeCol != len(domainTableIndent)+40+2 || latCol != typeCol+minTypeWidth+2 {
		t.Errorf("header columns: Type at %d, Latency at %d in %q", typeCol, latCol, header)
	}
	for _, want := range []struct{ name, status string }{{"A", "OK"}, {"TXT", "OK"}, {"NS", "CONN_ERR"}} {
		found := false
		for _, l := range lines {
			if len(l) > latCol && strings.TrimSpace(l[typeCol:latCol]) == want.name && strings.Contains(l, want.status) {
				found = true
			}
		}
		if !found {
			t.Errorf("no row with type %s in the Type column:\n%s", want.name, got)
		}
	}
	if !strings.Contains(got, `      Answer: TXT "v=spf1 -all"`) {
		t.Errorf("missing Answer line:\n%s", got)
	}
	if !strings.Contains(got, "Resolved IPs: 192.0.2.1") {
		t.Errorf("missing Resolved IPs line:\n%s", got)
	}
}

// A long type name widens the column for every row so the table stays
// aligned.
func TestPrintDomainResults_WideTypeName(t *testing.T) {
	results := []DomainResult{
		{Domain: "example.com", QType: dns.TypeA, Status: "OK", Latency: 5 * time.Millisecond},
		{Domain: "example.com", QType: 65280, Status: "NODATA", Latency: 5 * time.Millisecond},
	}
	got := captureFile(t, func(f *os.File) { printDomainResults(f, results) })
	lines := strings.Split(got, "\n")
	latCol := strings.Index(lines[1], "Latency")
	if latCol != len(domainTableIndent)+40+2+len("TYPE65280")+2 {
		t.Errorf("Latency at %d in header %q", latCol, lines[1])
	}
	for _, l := range lines[3:] {
		if strings.Contains(l, "5ms") && strings.Index(l, "5ms") != latCol {
			t.Errorf("row latency at %d, header at %d: %q", strings.Index(l, "5ms"), latCol, l)
		}
	}
}

// A result built without a type (as in older call paths) shows "-".
func TestPrintDomainResults_UnknownType(t *testing.T) {
	got := captureFile(t, func(f *os.File) {
		printDomainResults(f, []DomainResult{{Domain: "example.com", Status: "OK", Latency: time.Millisecond}})
	})
	if !strings.Contains(strings.Split(got, "\n")[3], "  -     ") {
		t.Errorf("row should show - for an unknown type:\n%s", got)
	}
}

func TestPrintServerResult_ByTypeLine(t *testing.T) {
	r := &ServerResult{
		Address: "192.0.2.53:53", Protocol: "udp", ResolveOK: true,
		DomainResults: []DomainResult{
			{Domain: "example.com", QType: dns.TypeA, Status: "OK", Latency: 10 * time.Millisecond},
			{Domain: "example.com", QType: dns.TypeTXT, Status: "OK", Latency: 30 * time.Millisecond},
		},
	}
	for _, dr := range r.DomainResults {
		r.TotalQueries++
		applyDomainResult(r, dr)
	}
	computeStats(r)
	got := captureFile(t, func(f *os.File) { printServerResult(f, r) })
	if !strings.Contains(got, "  By type:   A 10ms, TXT 30ms\n") {
		t.Errorf("missing By type line:\n%s", got)
	}

	// One type: no By type line.
	r.DomainResults = r.DomainResults[:1]
	got = captureFile(t, func(f *os.File) { printServerResult(f, r) })
	if strings.Contains(got, "By type") {
		t.Errorf("a single type should not print By type:\n%s", got)
	}
}

// --- end to end ---

type seenQuery struct {
	name  string
	qtype uint16
}

func recordingUDPServer(t *testing.T) (string, func() []seenQuery) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenQuery
	addr := startMockUDPServer(t, func(query *dns.Msg) *dns.Msg {
		q := query.Question[0]
		mu.Lock()
		seen = append(seen, seenQuery{q.Header().Name, dns.RRToType(q)})
		mu.Unlock()
		resp := dnsmsg.NewReply(query)
		if dns.RRToType(q) == dns.TypeTXT {
			resp.Answer = append(resp.Answer, &dns.TXT{Hdr: rrHdr(q.Header().Name), TXT: rdata.TXT{Txt: []string{"hello"}}})
		}
		return resp
	})
	return addr, func() []seenQuery {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func TestRunInteractiveTest_PerDomainTypes(t *testing.T) {
	addr, seen := recordingUDPServer(t)
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "udp"}}}

	if err := RunInteractiveTest(cfg, []string{"example.com/TXT+NS", "example.net"}); err != nil {
		t.Fatal(err)
	}
	want := []seenQuery{
		{"example.com.", dns.TypeTXT},
		{"example.com.", dns.TypeNS},
		{"example.net.", dns.TypeA},
		{"example.net.", dns.TypeAAAA},
	}
	if got := seen(); !slices.Equal(got, want) {
		t.Errorf("queries=%v, want %v", got, want)
	}
}

func TestRunInteractiveTest_IPFamilyNarrowsDefault(t *testing.T) {
	addr, seen := recordingUDPServer(t)
	cfg := &config.Config{
		Upstream:         []config.UpstreamServer{{Address: addr, Protocol: "udp"}},
		UpstreamSettings: config.UpstreamSettings{BootstrapIPFamily: "ipv6"},
	}
	if err := RunInteractiveTest(cfg, []string{"example.net", "example.com/A"}); err != nil {
		t.Fatal(err)
	}
	want := []seenQuery{{"example.net.", dns.TypeAAAA}, {"example.com.", dns.TypeA}}
	if got := seen(); !slices.Equal(got, want) {
		t.Errorf("queries=%v, want %v", got, want)
	}
}

func TestRunInteractiveTest_InvalidEntrySendsNothing(t *testing.T) {
	addr, seen := recordingUDPServer(t)
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "udp"}}}
	err := RunInteractiveTest(cfg, []string{"example.com", "example.net/BOGUS"})
	if err == nil || !strings.Contains(err.Error(), "BOGUS") {
		t.Fatalf("err=%v, want an unknown record type error", err)
	}
	if got := seen(); len(got) != 0 {
		t.Errorf("sent %d queries before rejecting the input", len(got))
	}
}

// The startup test still sends one A query per domain.
func TestRunTests_OneTypePerDomain(t *testing.T) {
	addr, seen := recordingUDPServer(t)
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "udp"}}}
	results := runTests(t.Context(), cfg, []string{"example.com", "example.net"})
	want := []seenQuery{{"example.com.", dns.TypeA}, {"example.net.", dns.TypeA}}
	if got := seen(); !slices.Equal(got, want) {
		t.Errorf("queries=%v, want %v", got, want)
	}
	if results[0].DomainResults[0].QType != dns.TypeA {
		t.Errorf("QType=%d, want A", results[0].DomainResults[0].QType)
	}
}

func TestRunTargets_TXTAnswerEndToEnd(t *testing.T) {
	addr, _ := recordingUDPServer(t)
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "udp"}}}
	results := runTargets(t.Context(), cfg, []Target{{"example.com", []uint16{dns.TypeTXT}}})
	dr := results[0].DomainResults[0]
	if dr.Status != "OK" || !slices.Equal(dr.Answers, []string{`TXT "hello"`}) {
		t.Errorf("Status=%q Answers=%q", dr.Status, dr.Answers)
	}
}
