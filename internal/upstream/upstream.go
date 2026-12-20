// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
// Package upstream implements concurrent fan-out DNS resolution across
// multiple upstream servers with block-aware result selection.
package upstream

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// errQuestionMismatch reports an upstream reply whose question section does
// not match the query it was sent for.
var errQuestionMismatch = errors.New("response question does not match the query")

// Result holds the outcome of a query to one upstream.
type Result struct {
	// Index is the upstream's position in the configured list.
	Index int
	// Client is the server that gave the result.
	Client string
	// Name is the upstream's configured name (UpstreamOptions.Name); empty
	// when none is set.
	Name       string
	Msg        *dns.Msg
	Inspect    dnsmsg.InspectResult
	Err        error
	DurationMS int64  // wall-clock time for the upstream query in milliseconds
	Protocol   string // "doh", "dot", or "udp"
	// Attempts holds, for an upstream with several servers, the result of
	// each server query that had finished when the result was chosen, in
	// the order they finished; the last is this result's own. Nil for an
	// upstream with one server.
	Attempts []*Result
	// Pending lists the servers of the upstream still being asked when the
	// result was chosen (see Resolver.ask).
	Pending []ServerRef
}

// ServerRef names one server of an upstream.
type ServerRef struct {
	Address  string
	Protocol string // "doh", "dot", or "udp"
}

// OK reports whether the upstream responded without error and without
// server failure (SERVFAIL).
func (r *Result) OK() bool {
	return r.Err == nil && r.Msg != nil && !r.Inspect.ServFail
}

// Resolver fans out DNS queries to multiple upstreams and applies the
// block-consensus logic.
type Resolver struct {
	// ups holds the upstreams in priority order.
	ups []*upstreamSet
	// perFanOut is how many server queries a fan-out sends when every
	// server is healthy (see Upstreams).
	perFanOut     int
	timeout       time.Duration
	slowThreshold time.Duration
	logger        *logging.Logger
	edns          *edns.Middleware
}

// Client is the interface for a single upstream protocol.
type Client interface {
	// Query sends a DNS query and returns the response.
	Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
	// String returns a human-readable description.
	String() string
	// Close releases any connections the client holds. Pooling transports keep
	// sockets open between queries, so a finished client must be closed.
	// Safe to call more than once.
	Close()
}

// UpstreamOptions are the settings a Resolver applies to one upstream.
type UpstreamOptions struct {
	// Signals decide when a response is a block; nil uses the default set.
	Signals *dnsmsg.BlockSignals
	// Name identifies the upstream in text sent to DNS clients, the EDE of
	// a blocked reply. "" uses the full address of the server that answered
	// (FanOutResult.BlockedByName).
	Name string
	// Strategy picks the server of an upstream with several
	// (config.Strategy*); "" is config.DefaultStrategy.
	Strategy string
}

// withDefaults fills the unset fields of o, except Name, which stays empty
// when no name is configured.
func (o UpstreamOptions) withDefaults() UpstreamOptions {
	if o.Signals == nil {
		o.Signals = dnsmsg.DefaultBlockSignals()
	}
	if o.Strategy == "" {
		o.Strategy = config.DefaultStrategy
	}
	return o
}

// addUpstream adds an upstream with the given servers' clients.
func (r *Resolver) addUpstream(clients []Client, opts UpstreamOptions) {
	if len(clients) == 0 || len(clients) > maxServers {
		// Config validation allows at most 16; anything else is a bug in
		// the caller.
		panic(fmt.Sprintf("upstream: %d servers in one upstream, want 1 to %d", len(clients), maxServers))
	}
	u := &upstreamSet{opts: opts.withDefaults()}
	for _, c := range clients {
		u.servers = append(u.servers, &server{client: c})
	}
	r.ups = append(r.ups, u)
	r.perFanOut += u.perFanOut()
}

// NewResolver creates a resolver from the given config.
func NewResolver(cfg *config.Config, logger *logging.Logger) (*Resolver, error) {
	bootstrapIPs := ParseBootstrapDNSAddrs(cfg.UpstreamSettings.BootstrapDNS)
	ipFamily := cfg.UpstreamSettings.BootstrapIPFamily
	if ipFamily == "" {
		ipFamily = "auto"
	}
	resolveMode := cfg.UpstreamSettings.UpstreamTTL
	renewPercent := cfg.Cache.RenewPercent
	r := &Resolver{
		timeout:       time.Duration(cfg.UpstreamSettings.TimeoutMS) * time.Millisecond,
		slowThreshold: time.Duration(cfg.Logging.SlowUpstreamMS) * time.Millisecond,
		logger:        logger,
		edns:          edns.NewMiddleware(cfg),
	}
	for _, u := range cfg.Upstream {
		sig, err := u.ParseBlockSignals()
		if err != nil {
			r.Close()
			return nil, fmt.Errorf("upstream %s: %w", u.Endpoints()[0].Address, err)
		}
		var clients []Client
		for _, e := range u.Endpoints() {
			c, err := newEndpointClient(cfg, e, bootstrapIPs, ipFamily, resolveMode, renewPercent, logger)
			if err != nil {
				closeClients(clients)
				r.Close()
				return nil, fmt.Errorf("upstream %s: %w", e.Address, err)
			}
			clients = append(clients, c)
		}
		r.addUpstream(clients, UpstreamOptions{
			Signals:  sig,
			Name:     strings.TrimSpace(u.Name),
			Strategy: u.Strategy,
		})
	}
	return r, nil
}

// newEndpointClient creates the client of one upstream server, with the
// TLS settings the config gives it.
func newEndpointClient(cfg *config.Config, e config.UpstreamServer, bootstrapIPs []string, ipFamily string, resolveMode, renewPercent int, logger *logging.Logger) (Client, error) {
	var opts TLSOptions
	if e.Protocol != "udp" {
		var err error
		if opts, err = NewTLSOptions(cfg.UpstreamTLS(e)); err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
	}
	return NewClient(e, opts, bootstrapIPs, ipFamily, resolveMode, renewPercent, logger)
}

// NewResolverFromClients creates a resolver directly from client instances,
// every one with the default options. This is primarily useful for testing.
func NewResolverFromClients(clients []Client, timeout time.Duration, logger *logging.Logger) *Resolver {
	return NewResolverFromClientsWithOptions(clients, nil, nil, timeout, logger)
}

// NewResolverFromClientsWithOptions is NewResolverFromClients with the
// options of each client: opts[i] belongs to clients[i], and a missing entry
// or unset field uses the default. m is the EDNS middleware
// (edns.NewMiddleware); nil uses the default policy.
func NewResolverFromClientsWithOptions(clients []Client, opts []UpstreamOptions, m *edns.Middleware, timeout time.Duration, logger *logging.Logger) *Resolver {
	servers := make([][]Client, len(clients))
	for i, c := range clients {
		servers[i] = []Client{c}
	}
	return NewResolverFromServers(servers, opts, m, timeout, logger)
}

// NewResolverFromServers creates a resolver from the clients of each
// upstream's servers: servers[i] are the servers of upstream i, opts[i] its
// options (a missing entry or unset field uses the default). m is the EDNS
// middleware; nil uses the default policy.
func NewResolverFromServers(servers [][]Client, opts []UpstreamOptions, m *edns.Middleware, timeout time.Duration, logger *logging.Logger) *Resolver {
	if m == nil {
		m = defaultMiddleware()
	}
	r := &Resolver{
		timeout:       timeout,
		slowThreshold: 200 * time.Millisecond,
		logger:        logger,
		edns:          m,
	}
	for i, clients := range servers {
		var o UpstreamOptions
		if i < len(opts) {
			o = opts[i]
		}
		r.addUpstream(clients, o)
	}
	return r
}

// defaultMiddleware is the EDNS middleware of a resolver built without a
// config: the default privacy policy. Every resolver needs one, since it is
// what sets DO=1 on upstream queries.
func defaultMiddleware() *edns.Middleware {
	return edns.NewMiddleware(config.DefaultConfig())
}

// Close releases the connections held by every upstream client. Callers that
// build a Resolver for bounded work must call this.
func (r *Resolver) Close() {
	for _, u := range r.ups {
		for _, s := range u.servers {
			s.client.Close()
		}
	}
}

func closeClients(clients []Client) {
	for _, c := range clients {
		c.Close()
	}
}

// SlowThreshold returns the duration above which an upstream query is
// considered slow and logged as a warning.
func (r *Resolver) SlowThreshold() time.Duration {
	return r.slowThreshold
}

// normalizeDomain strips the trailing DNS root dot and converts any
// non-ASCII (Unicode) labels to their Punycode/ACE equivalent so that
// log messages always display the standard ASCII DNS form.
// On conversion failure the name is returned with only the trailing dot stripped.
func normalizeDomain(name string) string {
	name = strings.TrimSuffix(name, ".")
	if ascii, ok := dnsmsg.LookupASCII(name); ok {
		return ascii
	}
	return name
}

// clientTransport is the transport an upstream client queries over, which
// decides the transport-specific EDNS options of its queries (see
// edns.Transport). A plain client is UDP: it adds no keepalive (RFC 7828 is a
// MAY) and no padding (RFC 7830 s6) even when it retries over TCP.
func clientTransport(c Client) edns.Transport {
	switch c.(type) {
	case *DoTClient:
		return edns.TransportTLS
	case *DoHClient:
		return edns.TransportHTTPS
	default:
		return edns.TransportUDP
	}
}

// clientProtocol returns the short protocol label for a Client.
// Returns "doh" for DoHClient, "dot" for DoTClient, "udp" for PlainClient.
func clientProtocol(c Client) string {
	switch c.(type) {
	case *DoHClient:
		return "doh"
	case *DoTClient:
		return "dot"
	default:
		return "udp"
	}
}

// NewClient creates the client for an upstream server.
// opts applies to a DoH or DoT client.
func NewClient(srv config.UpstreamServer, opts TLSOptions, bootstrapIPs []string, ipFamily string, resolveMode int, renewPercent int, logger *logging.Logger) (Client, error) {
	switch srv.Protocol {
	case "doh":
		return NewDoHClient(srv.Address, opts, ipFamily, resolveMode, renewPercent, logger, bootstrapIPs...)
	case "dot":
		return NewDoTClient(srv.Address, opts, ipFamily, resolveMode, renewPercent, logger, bootstrapIPs...)
	case "udp":
		return NewPlainClient(srv.Address)
	default:
		return nil, fmt.Errorf("unsupported protocol %q", srv.Protocol)
	}
}

// FanOutResult holds the aggregated result of querying all upstreams.
type FanOutResult struct {
	// BestResponse is the response to send to the client. It is nil when no
	// upstream returned a usable answer; the caller then builds a SERVFAIL
	// from the client's own query.
	BestResponse *dns.Msg
	// Blocked is true if any upstream signalled a block.
	Blocked bool
	// BlockedBy is the upstream address that signalled the block (empty if from cache).
	BlockedBy string
	// BlockedByName names the same upstream for text sent to DNS clients:
	// its configured name, or else the full address of the server that
	// blocked. Empty if from cache.
	BlockedByName string
	// BlockSignal is the block signal of BlockedBy that matched, e.g.
	// "nxdomain_no_soa". Empty unless Blocked.
	BlockSignal string
	// AllResponded is true if every upstream returned a valid response.
	AllResponded bool
	// Cacheable is true if the result should be cached.
	Cacheable bool
	// Results holds individual upstream results (indexed by priority).
	Results []*Result
	// WaitAll, when non-nil, blocks until all upstream goroutines have
	// completed (or the query timeout expires) and returns the full per-upstream
	// Results slice. Present when a block was detected early before all
	// upstreams responded. Call from a goroutine to avoid blocking the
	// response path.
	WaitAll func() []*Result
}

// timedOut reports whether a query error means the server ran out of
// time: a context deadline, a socket deadline (a plain client sets one
// from the context) or a network timeout. It looks at error types only, so
// a server's own error text cannot pass for a timeout.
func timedOut(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// IsTimeout reports whether err looks like a timeout: timedOut, or error
// text that says so, for errors from other libraries that lose the type.
func IsTimeout(err error) bool {
	if timedOut(err) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out") ||
		strings.Contains(lower, "deadline exceeded")
}

// attempt sends query to server s of upstream idx and returns the result.
// It updates the server's counters and, for an upstream with several
// servers, its health; also when the upstream's result has been chosen
// already (see ask).
func (r *Resolver) attempt(ctx context.Context, idx int, s *server, query *dns.Msg, qname string) *Result {
	c, u := s.client, r.ups[idx]
	track := len(u.servers) > 1
	if r.logger.DebugEnabled() {
		r.logger.Debugf("Upstream[%d] query %s -> %s", idx, qname, c)
	}

	// RFC 6891: rebuild OPT record from scratch for upstream
	upstreamQuery := r.edns.PrepareUpstreamQuery(query, c.String(), clientTransport(c))

	if track {
		s.health.started()
	}
	start := time.Now()
	resp, err := c.Query(ctx, upstreamQuery)
	elapsed := time.Since(start)
	if err == nil && !dnsmsg.MatchesQuestion(upstreamQuery, resp) {
		// RFC 5452 s9.1: a reply for another question is never an answer to
		// this one, and would be cached under this query's key.
		resp, err = nil, errQuestionMismatch
	}

	res := &Result{
		Index:      idx,
		Client:     c.String(),
		Name:       u.opts.Name,
		Msg:        resp,
		Err:        err,
		DurationMS: elapsed.Milliseconds(),
		Protocol:   clientProtocol(c),
	}
	slow := r.slowThreshold > 0 && elapsed > r.slowThreshold
	if err != nil {
		// A server of an upstream with several is logged at debug level:
		// another server may have answered for the upstream already, and
		// a server that keeps failing shows in its counters and is skipped.
		logf := r.logger.Warnf
		if track {
			s.health.failed(time.Now())
			logf = r.logger.Debugf
		}
		if timedOut(err) {
			logf("Upstream[%d] %s timed out resolving %s", idx, c, qname)
		} else {
			logf("Upstream[%d] %s error resolving %s: %v", idx, c, qname, err)
		}
		res.Inspect = dnsmsg.InspectResult{ServFail: true}
	} else {
		if track {
			s.health.answered(elapsed)
		}
		if slow {
			r.logger.Warnf("Slow upstream[%d] %s took %dms to resolve %s", idx, c, elapsed.Milliseconds(), qname)
		}
		// RFC 7873: update per-upstream cookie state immediately after
		// receiving the response so that the correct upstream address is
		// recorded. This must happen before result aggregation, where the
		// address is no longer tracked.
		r.edns.ProcessResponseCookieOnly(resp, c.String())
		res.Inspect = u.opts.Signals.Inspect(resp)
		if track {
			s.health.rate(elapsed, res.OK())
		}
	}

	if r.logger.DebugEnabled() {
		r.logger.Debugf("Upstream[%d] %s: blocked=%v signal=%q servfail=%v rcode=%d err=%v",
			idx, c, res.Inspect.Blocked, res.Inspect.BlockSignal, res.Inspect.ServFail, res.Inspect.Rcode, err)
	}
	s.stats.record(res, elapsed, slow)
	return res
}

// resolveUpstream asks upstream idx and writes its Result into results[idx]
// under mu. A signal is sent on blockDetected if the result is a block.
func (r *Resolver) resolveUpstream(ctx context.Context, idx int, query *dns.Msg, qname string, results []*Result, mu *sync.Mutex, blockDetected chan<- struct{}) {
	start := time.Now()
	res := r.ask(ctx, idx, query, qname)
	r.ups[idx].stats.record(res, time.Since(start), false)

	mu.Lock()
	results[idx] = res
	isBlock := res.OK() && res.Inspect.Blocked
	mu.Unlock()

	if isBlock {
		select {
		case blockDetected <- struct{}{}:
		default:
		}
	}
}

// Resolve queries all upstream servers concurrently and returns the
// aggregated result following the block-consensus algorithm:
//
//  1. If ANY upstream signals blocked -> return blocked, cache if all responded
//  2. If NOT blocked and ALL responded without server error -> cache from 1st
//  3. If some have server errors -> don't cache, return best available
//  4. If servers disagree on NXDOMAIN -> don't cache
//
// Every upstream gets until the resolver timeout to answer. A block from any
// upstream ends the wait at once: block-wins needs no other answer, so when a
// block arrives before all upstreams have responded, Resolve returns
// immediately with a FanOutResult whose WaitAll field is non-nil. The caller
// should spawn a goroutine that calls WaitAll() to obtain the complete
// per-upstream results for structured logging.
func (r *Resolver) Resolve(ctx context.Context, query *dns.Msg) *FanOutResult {
	n := len(r.ups)
	results := make([]*Result, n)
	var mu sync.Mutex
	var wg sync.WaitGroup
	blockDetected := make(chan struct{}, 1)

	// Detach from the request context so upstream goroutines and the WaitAll
	// goroutine in the caller continue running after the HTTP/plain handler
	// returns the response to the client.
	queryCtx, cancel := context.WithTimeout(context.Background(), r.timeout)

	qname := ""
	if len(query.Question) > 0 {
		qname = normalizeDomain(query.Question[0].Header().Name)
	}

	// Fan out to all upstreams
	for i := range r.ups {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r.resolveUpstream(queryCtx, idx, query, qname, results, &mu, blockDetected)
		}(i)
	}

	allDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(allDone)
	}()

	// Wait for the first of: a block, every upstream settled, or the timeout.
	// An allowed answer needs every upstream (block-wins), so only a block
	// can end the wait early.
	earlyBlock := false
	select {
	case <-blockDetected:
		earlyBlock = true
	case <-allDone:
	case <-queryCtx.Done():
	}

	// Early block: at least one upstream signalled a block before all responded.
	// Return to the client immediately; provide WaitAll for deferred logging.
	if earlyBlock {
		select {
		case <-allDone:
			// All upstreams finished before we could return early.
			// Fall through to the normal aggregation path.
		default:
			// Snapshot results under mu before reading: goroutines may still be
			// writing to results[i] for upstreams that haven't finished yet.
			mu.Lock()
			snapshot := make([]*Result, len(results))
			copy(snapshot, results)
			mu.Unlock()
			partialResult := r.selectResult(snapshot)
			// Resolve owns the detached context, not the caller. cancel used
			// to live only inside WaitAll, so a caller that never invoked it
			// (the plain-text logging path, and the cache refresh) leaked the
			// context and its timer for the full upstream timeout.
			go func() {
				<-allDone
				cancel()
			}()
			partialResult.WaitAll = func() []*Result {
				<-allDone
				mu.Lock()
				out := make([]*Result, len(results))
				copy(out, results)
				mu.Unlock()
				return out
			}
			return partialResult
		}
	}

	// Ensure all goroutines have finished before returning. On a timeout,
	// cancel makes every upstream still running give up at once.
	cancel()
	<-allDone

	return r.selectResult(results)
}

// countResults tallies OK responses and finds the first block result.
func countResults(results []*Result) (okCount int, blockedResult *Result) {
	for _, res := range results {
		if res == nil || !res.OK() {
			continue
		}
		okCount++
		if blockedResult == nil && res.Inspect.Blocked {
			blockedResult = res
		}
	}
	return
}

// pickBestResponse returns the best OK response, preferring responses that
// carry DNSSEC data (RRSIG records or AD=1) over unsigned ones. Among DNSSEC
// responses the lowest-index (highest-priority) wins. If no upstream returned
// DNSSEC data the lowest-index valid response is used.
func pickBestResponse(results []*Result) *dns.Msg {
	var fallback *dns.Msg
	for _, res := range results {
		if res == nil || !res.OK() {
			continue
		}
		if res.Inspect.HasDNSSEC {
			return res.Msg
		}
		if fallback == nil {
			fallback = res.Msg
		}
	}
	return fallback
}

// selectResult applies the block-consensus algorithm to pick the best response.
func (r *Resolver) selectResult(results []*Result) *FanOutResult {
	out := &FanOutResult{Results: results}

	okCount, blockedResult := countResults(results)
	out.AllResponded = okCount == len(results)

	if blockedResult != nil {
		out.BestResponse = blockedResult.Msg
		out.Blocked = true
		out.BlockedBy = blockedResult.Client
		out.BlockedByName = cmp.Or(blockedResult.Name, blockedResult.Client)
		out.BlockSignal = blockedResult.Inspect.BlockSignal
		out.Cacheable = out.AllResponded
		return out
	}

	out.BestResponse = pickBestResponse(results)
	if out.BestResponse == nil {
		return out
	}

	out.Cacheable = out.AllResponded && !r.hasNXDomainDisagreement(results)
	return out
}

// hasNXDomainDisagreement returns true if some OK results return NXDOMAIN
// and others don't (servers disagree).
func (r *Resolver) hasNXDomainDisagreement(results []*Result) bool {
	hasNX := false
	hasNonNX := false
	for _, res := range results {
		if res == nil || !res.OK() {
			continue
		}
		if res.Inspect.NXDomain {
			hasNX = true
		} else {
			hasNonNX = true
		}
	}
	return hasNX && hasNonNX
}
