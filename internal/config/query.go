// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/http"
	"strings"
)

// ANY query policies (query_handling.any_queries; RFC 8482).
const (
	// ANYMinimal answers every ANY query with one synthesized HINFO record
	// (RFC 8482 section 4.2) and sends nothing upstream.
	ANYMinimal = "minimal"
	// ANYMinimalUDP does so over UDP only; over TCP, DoT and DoH, whose
	// source cannot be spoofed for amplification, ANY queries go upstream.
	ANYMinimalUDP = "minimal_udp"
	// ANYForward sends ANY queries upstream like any other.
	ANYForward = "forward"
)

// defaultANYTTL is query_handling.any_ttl: RFC 8482 section 4.2 asks for a
// TTL large enough to stop frequent repeat ANY queries, chosen by the
// operator.
const defaultANYTTL = 3600

// QueryHandlingConfig is [query_handling]: what DNSieve does with query
// types and answers beyond filtering.
type QueryHandlingConfig struct {
	// ANYQueries is one of ANYMinimal, ANYMinimalUDP and ANYForward.
	ANYQueries string `toml:"any_queries"`
	// ANYTTL is the TTL of the synthesized HINFO record, in seconds.
	ANYTTL int `toml:"any_ttl"`
	// ScrubResponses removes records from an upstream answer that do not
	// belong to the question (see dnsmsg.Scrub).
	ScrubResponses bool `toml:"scrub_responses"`
}

// DefaultQueryHandling returns the [query_handling] defaults.
func DefaultQueryHandling() QueryHandlingConfig {
	return QueryHandlingConfig{
		ANYQueries:     ANYMinimal,
		ANYTTL:         defaultANYTTL,
		ScrubResponses: true,
	}
}

func applyQueryHandlingDefaults(cfg *Config) {
	if cfg.QueryHandling.ANYQueries == "" {
		cfg.QueryHandling.ANYQueries = ANYMinimal
	}
}

// validateQueryHandling checks [query_handling].
func (c *Config) validateQueryHandling() (warnings []string, errors []string) {
	q := c.QueryHandling
	switch q.ANYQueries {
	case ANYMinimal, ANYMinimalUDP, ANYForward:
	default:
		errors = append(errors, fmt.Sprintf("query_handling any_queries=%q is invalid, must be %q, %q or %q",
			q.ANYQueries, ANYMinimal, ANYMinimalUDP, ANYForward))
	}
	if q.ANYTTL < 0 || q.ANYTTL > MaxRecordTTL {
		errors = append(errors, fmt.Sprintf("query_handling any_ttl=%d is invalid, must be 0-%d", q.ANYTTL, MaxRecordTTL))
	}
	return warnings, errors
}

// Defaults of the per-client rate limit, sized like the connection limits
// for a large deployment: an ordinary host sends a few queries per second,
// a busy NAT gateway or forwarder a few thousand.
const (
	defaultRateLimitQPS   = 5000
	defaultRateLimitBurst = 10000
	defaultRateLimitV4    = 32
	defaultRateLimitV6    = 64
	defaultTruncateEvery  = 2
)

// RateLimitConfig is [downstream.rate_limit]: the queries per second one
// client may send. UDP and the connection-based transports (TCP, DoT, DoH)
// are counted apart.
type RateLimitConfig struct {
	// QueriesPerSecond is the sustained rate; 0 turns the limit off.
	QueriesPerSecond int `toml:"queries_per_second"`
	// Burst is how many queries above the rate a client may send at once;
	// 0 means QueriesPerSecond.
	Burst int `toml:"burst"`
	// IPv4Prefix and IPv6Prefix are the prefix lengths of the addresses
	// limited together as one client.
	IPv4Prefix int `toml:"ipv4_prefix"`
	IPv6Prefix int `toml:"ipv6_prefix"`
	// UDPTruncateEvery: of the UDP queries over the limit, every Nth gets
	// an empty truncated reply and the rest are dropped. 0 drops them all.
	UDPTruncateEvery int `toml:"udp_truncate_every"`
	// Exempt lists addresses or CIDR prefixes never limited.
	Exempt []string `toml:"exempt"`
}

// DefaultRateLimit returns the [downstream.rate_limit] defaults, with a
// fresh Exempt slice per call.
func DefaultRateLimit() RateLimitConfig {
	return RateLimitConfig{
		QueriesPerSecond: defaultRateLimitQPS,
		Burst:            defaultRateLimitBurst,
		IPv4Prefix:       defaultRateLimitV4,
		IPv6Prefix:       defaultRateLimitV6,
		UDPTruncateEvery: defaultTruncateEvery,
		Exempt:           loopbackPrefixes(),
	}
}

// validateRateLimit checks [downstream.rate_limit].
func (c *Config) validateRateLimit() (warnings []string, errors []string) {
	r := c.Downstream.RateLimit
	if r.QueriesPerSecond < 0 {
		errors = append(errors, fmt.Sprintf("downstream.rate_limit queries_per_second=%d is invalid, must be >= 0 (0 = no limit)", r.QueriesPerSecond))
	}
	if r.Burst < 0 {
		errors = append(errors, fmt.Sprintf("downstream.rate_limit burst=%d is invalid, must be >= 0 (0 = queries_per_second)", r.Burst))
	}
	if r.IPv4Prefix < 1 || r.IPv4Prefix > 32 {
		errors = append(errors, fmt.Sprintf("downstream.rate_limit ipv4_prefix=%d is invalid, must be 1-32", r.IPv4Prefix))
	}
	if r.IPv6Prefix < 1 || r.IPv6Prefix > 128 {
		errors = append(errors, fmt.Sprintf("downstream.rate_limit ipv6_prefix=%d is invalid, must be 1-128", r.IPv6Prefix))
	}
	if r.UDPTruncateEvery < 0 {
		errors = append(errors, fmt.Sprintf("downstream.rate_limit udp_truncate_every=%d is invalid, must be >= 0 (0 = drop every UDP query over the limit)", r.UDPTruncateEvery))
	}
	if _, err := ParsePrefixList(r.Exempt); err != nil {
		errors = append(errors, fmt.Sprintf("downstream.rate_limit.exempt: %v", err))
	}
	return warnings, errors
}

// Client address headers a reverse proxy sets
// (downstream.doh.forwarded.header).
const (
	HeaderXForwardedFor = "X-Forwarded-For"
	HeaderForwarded     = "Forwarded" // RFC 7239
	HeaderXRealIP       = "X-Real-IP"
)

// ForwardedConfig is [downstream.doh.forwarded]: the client address of a
// DoH request that arrives through a trusted reverse proxy.
type ForwardedConfig struct {
	Enabled bool `toml:"enabled"`
	// Header is HeaderXForwardedFor, HeaderForwarded or HeaderXRealIP, in
	// any case.
	Header string `toml:"header"`
	// TrustedProxies lists the addresses or CIDR prefixes of the proxies
	// whose header is believed.
	TrustedProxies []string `toml:"trusted_proxies"`
}

// DefaultForwarded returns the [downstream.doh.forwarded] defaults: on,
// trusting a proxy on the same host only, with a fresh slice per call.
func DefaultForwarded() ForwardedConfig {
	return ForwardedConfig{
		Enabled:        true,
		Header:         HeaderXForwardedFor,
		TrustedProxies: loopbackPrefixes(),
	}
}

// CanonicalHeader returns Header in canonical form, or "" when it is not one
// of the supported headers.
func (f ForwardedConfig) CanonicalHeader() string {
	switch http.CanonicalHeaderKey(strings.TrimSpace(f.Header)) {
	case "X-Forwarded-For":
		return HeaderXForwardedFor
	case "Forwarded":
		return HeaderForwarded
	case "X-Real-Ip":
		return HeaderXRealIP
	}
	return ""
}

// validateForwarded checks [downstream.doh.forwarded].
func (c *Config) validateForwarded() (warnings []string, errors []string) {
	f := c.Downstream.DoH.Forwarded
	if !f.Enabled {
		return nil, nil
	}
	if f.CanonicalHeader() == "" {
		errors = append(errors, fmt.Sprintf("downstream.doh.forwarded header=%q is invalid, must be %q, %q or %q",
			f.Header, HeaderXForwardedFor, HeaderForwarded, HeaderXRealIP))
	}
	set, err := ParsePrefixList(f.TrustedProxies)
	switch {
	case err != nil:
		errors = append(errors, fmt.Sprintf("downstream.doh.forwarded.trusted_proxies: %v", err))
	case set.CoversAFamily():
		warnings = append(warnings, "downstream.doh.forwarded.trusted_proxies trusts every address: any client can "+
			"claim to be any other in the header, which defeats access_control and the per-client limits; list only your proxies")
	case len(f.TrustedProxies) == 0:
		warnings = append(warnings, "downstream.doh.forwarded is enabled but trusted_proxies is empty: the header is never "+
			"used; add your proxy's address, or set enabled = false")
	}
	return warnings, errors
}

// loopbackPrefixes is the default of the address lists that name this host:
// a fresh slice each call, so one config cannot change another's.
func loopbackPrefixes() []string { return []string{"127.0.0.0/8", "::1/128"} }
