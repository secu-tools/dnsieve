// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package speed provides upstream DNS server speed testing and
// diagnostics for DNSieve.
package speed

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// DefaultTestDomains are the domains used as a fallback when no domains are
// supplied to --speed.
var DefaultTestDomains = []string{
	// Major technology providers
	"google.com",
	"apple.com",
	"microsoft.com",
	"cloudflare.com",
	"github.com",
	// Privacy-focused services
	"duckduckgo.com",
	"proton.me",
	"signal.org",
	"brave.com",
	"startpage.com",
}

// DomainResult holds the diagnostic outcome for a single domain query.
type DomainResult struct {
	Domain      string
	QType       uint16        // record type queried, e.g. dns.TypeA
	Status      string        // OK, NXDOMAIN, BLOCKED, NODATA, SERVFAIL, REFUSED, TIMEOUT, CERT_ERR, CONN_ERR, ERROR, RCODEn
	Latency     time.Duration // single round-trip from query send to response receipt; zero on transport error
	DNSSEC      bool          // true if the response carries DNSSEC data (AD bit or RRSIG)
	EDECode     string        // non-empty when an EDE option is present, e.g. "15:Blocked"
	BlockSignal string        // the upstream's configured block signal that matched; empty unless blocked
	ResolvedIPs []string      // A or AAAA addresses from the answer section; nil when no IPs were returned
	Answers     []string      // other answer records as "TYPE rdata"; only filled for non-A/AAAA queries
	Error       string        // why the query failed; only set for TIMEOUT, CERT_ERR, CONN_ERR and ERROR
}

// ServerResult holds the test results for a single upstream server.
type ServerResult struct {
	Address          string
	Protocol         string
	ResolveOK        bool
	Latencies        []time.Duration
	Errors           []string
	AvgLatency       time.Duration
	MinLatency       time.Duration
	MaxLatency       time.Duration
	DNSErrors        int
	ConnErrors       int
	Timeouts         int // queries with no response in time (not counted in ConnErrors)
	CertErrors       int
	TotalQueries     int
	SuccessCount     int
	DomainResults    []DomainResult
	NXDomains        int           // genuine NXDOMAIN responses (SOA present)
	Blocked          int           // sinkholed or filtered responses
	Refused          int           // REFUSED responses
	DNSSECAware      int           // responses with DNSSEC data (AD bit or RRSIG)
	BootstrapLatency time.Duration // round-trip for bootstrap DNS hostname resolution; 0 for IP/UDP upstreams
	BootstrapIP      string        // resolved IP of the upstream hostname; empty for IP/UDP upstreams
	TLS              string        // what the last TLS handshake negotiated; empty for UDP or before one

	// blockSignals classifies responses the way the proxy does for this
	// upstream (its block_signals setting). nil uses the default set.
	blockSignals *dnsmsg.BlockSignals
}

// RunInteractiveTest runs the speed test in interactive (CLI) mode. Each
// entry is "domain" or "domain/TYPE+TYPE" (see ParseTargets); no entries
// tests DefaultTestDomains. Output goes to stderr so it is visible
// immediately. An invalid entry returns an error before any query is sent.
func RunInteractiveTest(cfg *config.Config, entries []string) error {
	usingDefaults := len(entries) == 0
	if usingDefaults {
		entries = DefaultTestDomains
	}
	targets, err := ParseTargets(entries, speedIPFamily(cfg))
	if err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr, "DNSieve Upstream Speed Test")
	fmt.Fprintln(os.Stderr, "===========================")
	fmt.Fprintf(os.Stderr, "Testing %d upstream server(s) with %d domain(s), %d queries each...\n",
		len(endpoints(cfg)), len(targets), queryCount(targets))
	if usingDefaults {
		fmt.Fprintln(os.Stderr, "Domains (built-in defaults):")
	} else {
		fmt.Fprintln(os.Stderr, "Domains (user-supplied):")
	}
	for _, t := range targets {
		fmt.Fprintf(os.Stderr, "  %s\n", t)
	}
	fmt.Fprintln(os.Stderr)

	results := runTargets(context.Background(), cfg, targets)
	printResults(results, os.Stderr)
	return nil
}

// StartStartupTest runs RunStartupTest in the background, so the server does
// not wait for it. stop ends the test, without waiting for the queries under
// way, and returns once it no longer uses logger; call it before closing the
// logger.
func StartStartupTest(cfg *config.Config, logger *logging.Logger) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunStartupTest(ctx, cfg, logger)
	}()
	return func() {
		cancel()
		<-done
	}
}

// RunStartupTest runs a brief speed test and logs the results, or nothing if
// ctx ends first.
func RunStartupTest(ctx context.Context, cfg *config.Config, logger *logging.Logger) {
	domains := DefaultTestDomains[:3] // Use fewer domains at startup
	done := make(chan []ServerResult, 1)
	go func() { done <- runTests(ctx, cfg, domains) }()
	var results []ServerResult
	select {
	case results = <-done:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return
	}

	for _, r := range results {
		if r.SuccessCount > 0 {
			logger.Infof("Speed test: %s (%s) avg=%v min=%v max=%v success=%d/%d",
				r.Address, r.Protocol, r.AvgLatency.Round(time.Millisecond),
				r.MinLatency.Round(time.Millisecond), r.MaxLatency.Round(time.Millisecond),
				r.SuccessCount, r.TotalQueries)
		}
		if r.TLS != "" {
			logger.Infof("Speed test: %s TLS: %s", r.Address, r.TLS)
		}

		if r.AvgLatency > 500*time.Millisecond && r.SuccessCount > 0 {
			logger.Warnf("Upstream %s is slow (avg %v) -- this may impact DNS resolution speed", r.Address, r.AvgLatency.Round(time.Millisecond))
		}
		if r.Timeouts > 0 {
			logger.Warnf("Upstream %s had %d timeout(s) during speed test", r.Address, r.Timeouts)
		}
		if r.ConnErrors > 0 {
			logger.Warnf("Upstream %s had %d connection error(s) during speed test", r.Address, r.ConnErrors)
		}
		if r.CertErrors > 0 {
			logger.Warnf("Upstream %s had %d certificate error(s) during speed test", r.Address, r.CertErrors)
		}
		if r.DNSErrors > 0 {
			logger.Warnf("Upstream %s had %d DNS error(s) during speed test", r.Address, r.DNSErrors)
		}
		if r.Blocked > 0 {
			logger.Warnf("Upstream %s filtered or sinkholed %d domain(s) during speed test", r.Address, r.Blocked)
		}
		if r.SuccessCount == 0 {
			logger.Warnf("Upstream %s failed all %d queries during speed test", r.Address, r.TotalQueries)
		}
	}
}

func speedIPFamily(cfg *config.Config) string {
	if cfg.UpstreamSettings.BootstrapIPFamily == "" {
		return "auto"
	}
	return cfg.UpstreamSettings.BootstrapIPFamily
}

// runTests queries each domain once, with A (or AAAA when
// bootstrap_ip_family is ipv6), testing every server at the same time. The
// startup test uses it. Results are in the order of endpoints.
func runTests(ctx context.Context, cfg *config.Config, domains []string) []ServerResult {
	ipFamily := speedIPFamily(cfg)
	qtype := familyQueryType(ipFamily)
	targets := make([]Target, len(domains))
	for i, d := range domains {
		targets[i] = Target{Domain: d, Types: []uint16{qtype}}
	}
	servers := endpoints(cfg)
	results := make([]ServerResult, len(servers))
	var wg sync.WaitGroup
	for i, u := range servers {
		wg.Go(func() {
			results[i] = testServer(ctx, u, cfg.UpstreamTLS(u), cfg.UpstreamSettings.BootstrapDNS, ipFamily, targets)
		})
	}
	wg.Wait()
	return results
}

// runTargets tests one server after another, for --speed: the servers are
// compared, so none is measured while another is.
func runTargets(ctx context.Context, cfg *config.Config, targets []Target) []ServerResult {
	var results []ServerResult
	for _, u := range endpoints(cfg) {
		// Test with the TLS settings the proxy would use for this server.
		results = append(results, testServer(ctx, u, cfg.UpstreamTLS(u), cfg.UpstreamSettings.BootstrapDNS, speedIPFamily(cfg), targets))
	}
	return results
}

// endpoints returns every server of every upstream, in priority order, each
// with its upstream's block_signals and its own TLS settings.
func endpoints(cfg *config.Config) []config.UpstreamServer {
	var out []config.UpstreamServer
	for i := range cfg.Upstream {
		out = append(out, cfg.Upstream[i].Endpoints()...)
	}
	return out
}

func testServer(ctx context.Context, srv config.UpstreamServer, tlsCfg config.ClientTLS, bootstrapDNS, ipFamily string, targets []Target) ServerResult {
	r := ServerResult{
		Address:  srv.Address,
		Protocol: srv.Protocol,
	}

	signals, err := srv.ParseBlockSignals()
	if err != nil {
		r.Errors = append(r.Errors, fmt.Sprintf("invalid block_signals: %v", err))
		return r
	}
	r.blockSignals = signals

	r.ResolveOK = checkBootstrapResolve(ctx, &r, srv, bootstrapDNS, ipFamily)

	bootstrapIPs := upstream.ParseBootstrapDNSAddrs(bootstrapDNS)
	client, err := createClient(srv, tlsCfg, bootstrapIPs, ipFamily)
	if err != nil {
		r.Errors = append(r.Errors, fmt.Sprintf("client creation failed: %v", err))
		return r
	}
	// Throwaway client: without Close it would leave pooled connections open
	// for every configured upstream.
	defer client.Close()

	for _, t := range targets {
		for _, qtype := range t.Types {
			if ctx.Err() != nil {
				return r
			}
			queryDomainType(ctx, &r, client, t.Domain, qtype)
		}
	}
	if c, ok := client.(interface{ NegotiatedTLS() string }); ok {
		r.TLS = c.NegotiatedTLS()
	}

	computeStats(&r)
	return r
}

func checkBootstrapResolve(ctx context.Context, r *ServerResult, srv config.UpstreamServer, bootstrapDNS, ipFamily string) bool {
	if srv.Protocol != "doh" && srv.Protocol != "dot" {
		return true
	}
	host := extractHost(srv.Address, srv.Protocol)
	if host == "" || net.ParseIP(host) != nil {
		return true
	}
	resolver := bootstrapDNS
	if resolver == "" {
		resolver = "system"
	}
	start := time.Now()
	ip, err := resolveHost(ctx, host, bootstrapDNS, ipFamily)
	r.BootstrapLatency = time.Since(start)
	if err != nil {
		r.Errors = append(r.Errors, fmt.Sprintf("bootstrap DNS resolve failed for %s (via %s): %v", host, resolver, err))
		return false
	}
	r.BootstrapIP = ip
	return true
}

// queryDomainType queries one record type of a domain against the upstream
// client and records the result.
//
// Latency in the resulting DomainResult is the single end-to-end round-trip
// measured from immediately before client.Query is called to immediately after
// it returns.  Context creation and query assembly are not included.
func queryDomainType(ctx context.Context, r *ServerResult, client upstream.Client, domain string, qtype uint16) {
	r.TotalQueries++

	query := new(dns.Msg)
	dnsutil.SetQuestion(query, dnsutil.Fqdn(domain), qtype)
	query.RecursionDesired = true
	// Signal EDNS0 support so that upstream resolvers include Extended DNS Error
	// (EDE) options in their responses (RFC 8914).  Without an OPT record,
	// resolvers such as Quad9 return SERVFAIL for filtered domains but omit the
	// EDE option, making it impossible to distinguish a genuine server failure
	// from a policy block.
	query.UDPSize = 4096
	query.Security = true // DO, as the proxy's own queries

	// Latency is measured as the single round-trip from query send to response
	// receipt.  Context creation and query assembly are excluded from the timing
	// window deliberately.
	ctx, cancel := context.WithTimeout(ctx, speedQueryTimeout)
	start := time.Now()
	resp, err := client.Query(ctx, query)
	elapsed := time.Since(start)
	cancel()

	if err != nil {
		classifyError(r, domain, qtype, err)
		return
	}

	dr := classifyDomainResult(domain, resp, elapsed, r.blockSignals)
	dr.QType = qtype
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		dr.Answers = extractAnswerRecords(resp)
	}
	r.DomainResults = append(r.DomainResults, dr)
	applyDomainResult(r, dr)
}

// speedQueryTimeout bounds each speed test query. A variable so tests can
// shorten it.
var speedQueryTimeout = 5 * time.Second

// classifyError records a query that got no DNS response. Timeouts are
// checked first: their text can also look like a TLS or connection error
// ("net/http: TLS handshake timeout").
func classifyError(r *ServerResult, domain string, qtype uint16, err error) {
	errStr := err.Error()
	dr := DomainResult{Domain: domain, QType: qtype, Error: errStr}
	switch {
	case upstream.IsTimeout(err):
		r.Timeouts++
		dr.Status = "TIMEOUT"
		if errors.Is(err, context.DeadlineExceeded) {
			dr.Error = fmt.Sprintf("no response within %v", speedQueryTimeout)
		}
	case isCertError(errStr):
		r.CertErrors++
		dr.Status = "CERT_ERR"
	case isConnError(errStr):
		r.ConnErrors++
		dr.Status = "CONN_ERR"
	default:
		r.DNSErrors++
		dr.Status = "ERROR"
	}
	r.DomainResults = append(r.DomainResults, dr)
}

// classifyDomainResult classifies a DNS response into a DomainResult with the
// upstream's block signals, the same way the proxy classifies it.
func classifyDomainResult(domain string, resp *dns.Msg, elapsed time.Duration, signals *dnsmsg.BlockSignals) DomainResult {
	ir := signals.Inspect(resp)
	dr := DomainResult{
		Domain:      domain,
		Latency:     elapsed,
		DNSSEC:      ir.HasDNSSEC,
		EDECode:     extractEDECode(resp),
		BlockSignal: ir.BlockSignal,
		ResolvedIPs: extractAnswerIPs(resp),
	}
	setDomainStatus(&dr, resp, ir)
	return dr
}

// extractAnswerIPs returns all A and AAAA addresses present in the answer
// section of msg. Returns nil when the answer section is empty.
func extractAnswerIPs(msg *dns.Msg) []string {
	var ips []string
	for _, rr := range msg.Answer {
		switch a := rr.(type) {
		case *dns.A:
			ips = append(ips, a.Addr.String())
		case *dns.AAAA:
			ips = append(ips, a.Addr.String())
		}
	}
	return ips
}

// Limits for the answer lines printed under a non-A/AAAA query.
const (
	maxAnswerLines = 5
	maxAnswerLen   = 100
)

// extractAnswerRecords returns the answer section as "TYPE rdata" lines,
// e.g. "MX 10 mail.example.com.", at most maxAnswerLines of them (plus a
// "(N more)" line) and each at most maxAnswerLen characters.
func extractAnswerRecords(msg *dns.Msg) []string {
	var out []string
	for i, rr := range msg.Answer {
		if i == maxAnswerLines {
			out = append(out, fmt.Sprintf("(%d more)", len(msg.Answer)-i))
			break
		}
		line := dnsutil.TypeToString(dns.RRToType(rr))
		if d := rr.Data(); d != nil {
			line += " " + d.String()
		}
		out = append(out, truncateText(line, maxAnswerLen))
	}
	return out
}

// setDomainStatus assigns Status on dr based on the inspection result. A
// response that matched one of the upstream's block signals is BLOCKED (or
// REFUSED when the signal matched a REFUSED rcode), whatever its rcode.
// Unmatched failures report SERVFAIL or their own rcode.
func setDomainStatus(dr *DomainResult, resp *dns.Msg, ir dnsmsg.InspectResult) {
	switch {
	case ir.Blocked && ir.Rcode == dns.RcodeRefused:
		dr.Status = "REFUSED"
	case ir.Blocked:
		dr.Status = "BLOCKED"
	case ir.Rcode == dns.RcodeServerFailure || ir.Rcode == dns.RcodeBadCookie:
		dr.Status = "SERVFAIL"
	case ir.NXDomain:
		dr.Status = "NXDOMAIN"
	case ir.Rcode != dns.RcodeSuccess:
		dr.Status = fmt.Sprintf("RCODE%d", ir.Rcode)
	case len(resp.Answer) == 0:
		dr.Status = "NODATA"
	default:
		dr.Status = "OK"
	}
}

// extractEDECode returns a formatted EDE string for the first EDE option found
// in msg.Pseudo, e.g. "15:Blocked". Returns empty string when no EDE is present.
func extractEDECode(msg *dns.Msg) string {
	for _, rr := range msg.Pseudo {
		ede, ok := rr.(*dns.EDE)
		if !ok {
			continue
		}
		if name, ok := dns.ExtendedErrorToString[ede.InfoCode]; ok {
			return fmt.Sprintf("%d:%s", ede.InfoCode, name)
		}
		return strconv.Itoa(int(ede.InfoCode))
	}
	return ""
}

// applyDomainResult updates the aggregate counters on r from a classified response.
func applyDomainResult(r *ServerResult, dr DomainResult) {
	if dr.DNSSEC {
		r.DNSSECAware++
	}
	if !countsLatency(dr.Status) {
		r.DNSErrors++
		return
	}
	r.SuccessCount++
	r.Latencies = append(r.Latencies, dr.Latency)
	switch dr.Status {
	case "NXDOMAIN":
		r.NXDomains++
	case "BLOCKED":
		r.Blocked++
	case "REFUSED":
		r.Refused++
	}
}

func computeStats(r *ServerResult) {
	if len(r.Latencies) > 0 {
		var total time.Duration
		r.MinLatency = r.Latencies[0]
		r.MaxLatency = r.Latencies[0]
		for _, l := range r.Latencies {
			total += l
			if l < r.MinLatency {
				r.MinLatency = l
			}
			if l > r.MaxLatency {
				r.MaxLatency = l
			}
		}
		r.AvgLatency = total / time.Duration(len(r.Latencies))
	}
}

// createClient builds a client for srv the way the proxy does; a DoH or DoT
// client connects with tlsCfg.
func createClient(srv config.UpstreamServer, tlsCfg config.ClientTLS, bootstrapIPs []string, ipFamily string) (upstream.Client, error) {
	var opts upstream.TLSOptions
	if srv.Protocol != "udp" {
		var err error
		if opts, err = upstream.NewTLSOptions(tlsCfg); err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
	}
	return upstream.NewClient(srv, opts, bootstrapIPs, ipFamily, upstream.ResolveDisabled, 0, nil)
}

func extractHost(address, protocol string) string {
	if protocol == "doh" {
		// url.Hostname strips the port and the brackets of an IPv6 literal
		// ("https://[2606:4700::1111]/dns-query" -> "2606:4700::1111"); cutting
		// at the first ':' would leave "[2606".
		raw := address
		if !strings.Contains(raw, "://") {
			raw = "https://" + raw // tolerate a scheme-less "host/path"
		}
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
		return address
	}
	if protocol == "dot" {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return address
		}
		return host
	}
	return ""
}

// resolveHost returns an address of host, from the bootstrapDNS servers
// (comma-separated host:port list) the way the proxy looks it up, or from the
// system resolver when there are none.
func resolveHost(ctx context.Context, host, bootstrapDNS, ipFamily string) (string, error) {
	addrs := upstream.ParseBootstrapDNSAddrs(bootstrapDNS)
	if len(addrs) == 0 {
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			return "", err
		}
		return ips[0], nil // never empty without an error
	}
	return upstream.ResolveViaBootstrap(ctx, host, addrs, ipFamily)
}

func isCertError(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "certificate") ||
		strings.Contains(lower, "x509") ||
		strings.Contains(lower, "tls")
}

func isConnError(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "no such host") ||
		strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "i/o timeout") ||
		strings.Contains(lower, "network is unreachable")
}

func printResults(results []ServerResult, w *os.File) {
	// Sort by average latency (fastest first), failures last
	sort.Slice(results, func(i, j int) bool {
		if results[i].SuccessCount == 0 && results[j].SuccessCount > 0 {
			return false
		}
		if results[i].SuccessCount > 0 && results[j].SuccessCount == 0 {
			return true
		}
		return results[i].AvgLatency < results[j].AvgLatency
	})

	for _, r := range results {
		printServerResult(w, &r)
	}
}

func printServerResult(w *os.File, r *ServerResult) {
	fmt.Fprintf(w, "--- %s (%s) ---\n", r.Address, r.Protocol)

	if r.BootstrapLatency > 0 {
		fmt.Fprintf(w, "  Bootstrap: %s (%v)\n", r.BootstrapIP, r.BootstrapLatency.Round(time.Millisecond))
	}
	if r.TLS != "" {
		fmt.Fprintf(w, "  TLS:       %s\n", r.TLS)
	}

	if r.SuccessCount > 0 {
		fmt.Fprintf(w, "  Queries:   %d/%d responded\n", r.SuccessCount, r.TotalQueries)
		fmt.Fprintf(w, "  Avg:       %v\n", r.AvgLatency.Round(time.Millisecond))
		fmt.Fprintf(w, "  Min:       %v\n", r.MinLatency.Round(time.Millisecond))
		fmt.Fprintf(w, "  Max:       %v\n", r.MaxLatency.Round(time.Millisecond))

		if len(r.Latencies) > 1 {
			avg := float64(r.AvgLatency)
			var sumSq float64
			for _, l := range r.Latencies {
				diff := float64(l) - avg
				sumSq += diff * diff
			}
			stddev := time.Duration(math.Sqrt(sumSq / float64(len(r.Latencies))))
			fmt.Fprintf(w, "  Stddev:    %v\n", stddev.Round(time.Millisecond))
		}
		if byType := typeAverages(r.DomainResults); byType != "" {
			fmt.Fprintf(w, "  By type:   %s\n", byType)
		}
	} else {
		fmt.Fprintf(w, "  FAILED: all %d queries failed\n", r.TotalQueries)
	}

	printDomainResults(w, r.DomainResults)
	printWarnings(w, r)
	for _, e := range r.Errors {
		fmt.Fprintf(w, "  Error: %s\n", e)
	}
	fmt.Fprintln(w)
}

// typeAverages returns the average latency per record type, e.g.
// "A 21ms, AAAA 23ms, TXT 30ms", over the responses counted in the overall
// average. It is empty when only one record type was queried.
func typeAverages(results []DomainResult) string {
	var order []uint16
	sums := map[uint16]time.Duration{}
	counts := map[uint16]int{}
	for _, dr := range results {
		if _, seen := sums[dr.QType]; !seen {
			order = append(order, dr.QType)
			sums[dr.QType] = 0
		}
		if countsLatency(dr.Status) {
			sums[dr.QType] += dr.Latency
			counts[dr.QType]++
		}
	}
	if len(order) < 2 {
		return ""
	}
	parts := make([]string, 0, len(order))
	for _, qt := range order {
		avg := "--"
		if counts[qt] > 0 {
			avg = (sums[qt] / time.Duration(counts[qt])).Round(time.Millisecond).String()
		}
		parts = append(parts, dnsutil.TypeToString(qt)+" "+avg)
	}
	return strings.Join(parts, ", ")
}

// countsLatency reports whether a status is a response: it counts as a
// success and its latency goes into the averages. Every other status is an
// error.
func countsLatency(status string) bool {
	switch status {
	case "OK", "NODATA", "NXDOMAIN", "BLOCKED", "REFUSED":
		return true
	}
	return false
}

// domainTableIndent is the fixed 4-space indent applied to every table line.
const domainTableIndent = "    "

// minTypeWidth is the narrowest Type column, wide enough for its header.
const minTypeWidth = 4

func printDomainResults(w *os.File, results []DomainResult) {
	if len(results) == 0 {
		return
	}
	typeWidth := minTypeWidth
	for _, dr := range results {
		typeWidth = max(typeWidth, len(resultTypeName(dr)))
	}
	fmt.Fprintln(w, "  Domain Details:")
	// Header row
	fmt.Fprintf(w, "%s%-40s  %-*s  %-8s  %-10s  %s\n",
		domainTableIndent, "Domain", typeWidth, "Type", "Latency", "Status", "EDE/Info")
	// Separator
	fmt.Fprintf(w, "%s%-40s  %-*s  %-8s  %-10s  %s\n",
		domainTableIndent,
		strings.Repeat("-", 40),
		typeWidth, strings.Repeat("-", typeWidth),
		strings.Repeat("-", 8),
		strings.Repeat("-", 10),
		strings.Repeat("-", 8))
	for _, dr := range results {
		printDomainRow(w, dr, typeWidth)
	}
}

// resultTypeName is the Type column text; "-" when the type is unknown.
func resultTypeName(dr DomainResult) string {
	if dr.QType == 0 {
		return "-"
	}
	return dnsutil.TypeToString(dr.QType)
}

func printDomainRow(w *os.File, dr DomainResult, typeWidth int) {
	latStr := "--"
	if dr.Latency > 0 {
		latStr = dr.Latency.Round(time.Millisecond).String()
	}
	// Column order: domain | type | latency | status | EDE code
	line := fmt.Sprintf("%s%-40s  %-*s  %-8s  %-10s", domainTableIndent, truncateDomain(dr.Domain, 40),
		typeWidth, resultTypeName(dr), latStr, dr.Status)
	if dr.BlockSignal != "" {
		line += "  (" + dr.BlockSignal + ")"
	}
	switch {
	case dr.Error != "":
		line += "  " + truncateText(dr.Error, maxErrorLen)
	case dr.EDECode != "":
		line += "  " + dr.EDECode
	case dr.DNSSEC:
		line += "  [DNSSEC]"
	}
	fmt.Fprintln(w, line)
	if len(dr.ResolvedIPs) > 0 {
		fmt.Fprintf(w, "      Resolved IPs: %s\n", strings.Join(dr.ResolvedIPs, ", "))
	}
	for _, a := range dr.Answers {
		fmt.Fprintf(w, "      Answer: %s\n", a)
	}
	fmt.Fprintln(w)
}

// maxErrorLen caps the failure reason shown in the EDE/Info column.
const maxErrorLen = 80

// truncateText shortens s to at most maxLen bytes, ending in "...", without
// splitting a UTF-8 character.
func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	cut := maxLen - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// truncateHead keeps the start of s; it needs maxLen > 3 to fit "...".
func truncateHead(s string, maxLen int) string {
	if maxLen > 3 {
		return truncateText(s, maxLen)
	}
	return s[:maxLen]
}

// truncateDomain shortens domain to at most maxLen runes for display.
// When truncation is needed, exactly 3 dots are inserted; the TLD is kept
// in full and 5 characters from just before the TLD dot are preserved:
//
//	fuecionwoqrucoewunqcoruneuqo...adwde.com    (TLD=com)
//	fewquriounefxwoqureuwoq2d...uoqur.tokoyo    (TLD=tokoyo)
//	abc.def.fewqr.dsafe.rew...rewqf.yokohama    (TLD=yokohama)
//
// Falls back to a head-truncation with "..." when the TLD is too long
// to fit the suffix formula or the pre-TLD part is shorter than 5 chars.
func truncateDomain(domain string, maxLen int) string {
	if len(domain) <= maxLen {
		return domain
	}
	lastDot := strings.LastIndex(domain, ".")
	if lastDot < 1 {
		return truncateHead(domain, maxLen)
	}
	tld := domain[lastDot+1:]
	beforeTLD := domain[:lastDot]
	const tailLen = 5
	// Total suffix: "..." + 5 tail chars + "." + TLD
	suffixLen := 3 + tailLen + 1 + len(tld)
	prefixLen := maxLen - suffixLen
	if prefixLen < 1 || len(beforeTLD) < tailLen {
		return truncateHead(domain, maxLen)
	}
	tail := beforeTLD[len(beforeTLD)-tailLen:]
	return domain[:prefixLen] + "..." + tail + "." + tld
}

func printWarnings(w *os.File, r *ServerResult) {
	if !r.ResolveOK {
		fmt.Fprintf(w, "  WARNING: bootstrap DNS resolution failed for this server\n")
	}
	if r.AvgLatency > 500*time.Millisecond && r.SuccessCount > 0 {
		fmt.Fprintf(w, "  WARNING: slow server (avg > 500ms) -- may impact DNS speed\n")
	}
}
