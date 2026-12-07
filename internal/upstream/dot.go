// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/logging"
)

const (
	// defaultQueryTimeout bounds a single DoT exchange when the caller's
	// context carries no deadline.
	defaultQueryTimeout = 10 * time.Second
)

// DoTClient implements DNS-over-TLS (RFC 7858 / RFC 8310). Connections are
// pooled, reused across queries and shared by pipelined queries (RFC 7766);
// see dotpool.go.
type DoTClient struct {
	address     string
	displayAddr string
	tlsConfig   *tls.Config
	tls         *tlsState
	// pool holds the TLS connections and owns the address they point at.
	pool *dotPool
	// resolver is non-nil when TTL- or interval-based re-resolution is
	// configured. Addr() is called before each new connection to obtain the
	// current resolved IP, which may have been refreshed in the background.
	resolver *hostResolver
}

// NewDoTClient creates a DoT client for the given server address (host:port).
// bootstrapIPs is an optional list of host:port addresses used to resolve
// the DoT server hostname instead of the system resolver.
// ipFamily controls bootstrap address-family selection: "ipv4", "ipv6", or
// "auto" (default) to race both as per RFC 6555.
// resolveMode controls re-resolution after startup: resolveDisabled (-1)
// disables it (one-time resolution, default), resolveByTTL (0) re-resolves
// based on the DNS record TTL, and any positive value re-resolves every that
// many seconds. See resolve.go for details.
// renewPercent is the percentage of the TTL/interval remaining that triggers
// a background re-resolution (from cache.renew_percent); 0 disables it.
// logger receives debug messages when the upstream IP is re-resolved (nil = silent).
// tlsOpts is how the client checks and negotiates TLS.
func NewDoTClient(address string, tlsOpts TLSOptions, ipFamily string, resolveMode int, renewPercent int, logger *logging.Logger, bootstrapIPs ...string) (*DoTClient, error) {
	if address == "" {
		return nil, fmt.Errorf("empty DoT address")
	}

	// Extract hostname for TLS ServerName, adding the default port if absent.
	address, host, port := addrWithDefaultPort(address, defaultDoTPort)

	tlsCfg, state := newUpstreamTLSConfig(address, host, tlsOpts, logger)

	client := &DoTClient{
		address:     address,
		displayAddr: address,
		tlsConfig:   tlsCfg,
		tls:         state,
	}
	client.pool = newDotPool(effectiveMaxIdleConns(), defaultIdleTimeout, client.dial)

	if len(bootstrapIPs) > 0 && net.ParseIP(host) == nil {
		if resolveMode == resolveDisabled {
			// One-time resolution at construction (current behaviour).
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if ip, _, err := resolveViaBootstrap(ctx, host, bootstrapIPs, ipFamily); err == nil {
				client.address = net.JoinHostPort(ip, port)
			}
			// On resolution failure keep the original address; OS resolver
			// will be tried when dialling.
		} else {
			// Re-resolution enabled: create a hostResolver.
			hr := newHostResolver(host, port, bootstrapIPs, ipFamily, resolveMode, renewPercent, logger)
			if hr != nil {
				client.address = hr.Addr()
				client.resolver = hr
			}
		}
	}

	return client, nil
}

// Query sends a DNS query via DoT and returns the response.
// Per RFC 7858: DNS messages are sent over TLS on a TCP connection
// using the standard DNS TCP wire format (2-byte length prefix).
//
// When a hostResolver is configured the current resolved address is obtained
// before each connection attempt. A background refresh may have updated the
// address since the previous call; if the address has expired a synchronous
// re-resolution is performed first.
func (c *DoTClient) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	// Obtain the dial address: use the resolver if re-resolution is enabled.
	addr := c.address
	if c.resolver != nil {
		addr = c.resolver.Addr()
	}

	timeout, err := queryTimeout(ctx)
	if err != nil {
		return nil, err
	}

	// A shared connection may fail under this query for reasons unrelated to
	// it (the peer closed it while idle, or another query's reply broke the
	// stream), so one retry follows on a connection that did not fail.
	resp, retryable, err := c.pool.exchange(ctx, addr, msg, timeout)
	if err != nil && retryable && ctx.Err() == nil {
		if timeout, err = queryTimeout(ctx); err != nil {
			return nil, err
		}
		resp, _, err = c.pool.exchange(ctx, addr, msg, timeout)
	}
	if err != nil {
		return nil, shortNetError(err)
	}
	return resp, nil
}

// queryTimeout derives the per-query deadline from ctx, falling back to a
// fixed default when ctx carries no deadline.
func queryTimeout(ctx context.Context) (time.Duration, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return defaultQueryTimeout, nil
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0, context.DeadlineExceeded
	}
	return remaining, nil
}

// dial establishes a new TLS connection to addr. The pool calls it.
func (c *DoTClient) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    c.tlsConfig,
	}
	// tls.Dialer wraps a plain TCP dialer and applies TLS on top, so the
	// network must be "tcp". "tcp-tls" is not a recognised Go network type.
	return dialer.DialContext(ctx, "tcp", addr)
}

// Close releases the pooled connections; queries still in flight finish
// first. Safe to call more than once.
func (c *DoTClient) Close() {
	c.pool.close()
}

// shortNetError simplifies a *net.OpError by stripping the source and
// destination addresses from the error string. The upstream address is
// already present in the log prefix via Client.String(), so repeating it
// (along with internal local addresses) in the error message is redundant.
// Other error types are returned unchanged.
func shortNetError(err error) error {
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		return fmt.Errorf("%s %s: %w", netErr.Op, netErr.Net, netErr.Err)
	}
	return err
}

// NegotiatedTLS summarises the most recent TLS handshake, e.g.
// "TLS 1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256"; "" before the first.
func (c *DoTClient) NegotiatedTLS() string { return c.tls.negotiated() }

// String returns the configured address for this DoT client (hostname:port as
// specified in the configuration, not the resolved IP used for dialling).
func (c *DoTClient) String() string {
	return c.displayAddr
}
