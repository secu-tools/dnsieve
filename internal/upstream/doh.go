// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// DoHClient implements DNS-over-HTTPS (RFC 8484) using HTTP/2 POST
// with application/dns-message content type.
type DoHClient struct {
	url        string
	httpClient *http.Client
	tls        *tlsState
	// resolver is non-nil when TTL- or interval-based re-resolution is
	// configured. The transport's DialContext uses it to obtain the current
	// resolved IP whenever a new TCP connection is needed.
	resolver *hostResolver
}

// NewDoHClient creates a DoH client for the given server URL.
// bootstrapIPs is an optional list of host:port addresses used to resolve
// the DoH server hostname instead of the system resolver.
// ipFamily controls bootstrap address-family selection: "ipv4", "ipv6", or
// "auto" (default) to race both as per RFC 6555.
// resolveMode controls re-resolution after startup: resolveDisabled (-1)
// preserves the current behaviour (bootstrap DNS called on each new TCP
// connection via the transport's DialContext), resolveByTTL (0) and positive
// values use a hostResolver that caches the IP and refreshes it based on the
// DNS record TTL or a fixed interval. See resolve.go for details.
// renewPercent is the percentage of the TTL/interval remaining that triggers
// a background re-resolution (from cache.renew_percent); 0 disables it.
// logger receives debug messages when the upstream IP is re-resolved (nil = silent).
// tlsOpts is how the client checks and negotiates TLS.
func NewDoHClient(rawURL string, tlsOpts TLSOptions, ipFamily string, resolveMode int, renewPercent int, logger *logging.Logger, bootstrapIPs ...string) (*DoHClient, error) {
	if rawURL == "" {
		return nil, fmt.Errorf("empty DoH URL")
	}

	// HTTP/2 multiplexes every concurrent query onto one connection, so these
	// limits only bite when an upstream falls back to HTTP/1.1. Sized to match
	// the DoT pool; see defaultMaxIdleConns.
	maxIdle := effectiveMaxIdleConns()
	tlsCfg, state := newUpstreamTLSConfig(rawURL, "", tlsOpts, logger)
	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          maxIdle * 3,
		MaxIdleConnsPerHost:   maxIdle,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}

	client := &DoHClient{
		url: rawURL,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
			// Redirects are not followed: a 307 or 308 resends the query body
			// to the Location, which the http:// rule, verify_certificates and
			// cert_sha256 were never checked against (RFC 8484 s5). Query
			// reports the 3xx as an unexpected HTTP status.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		tls: state,
	}

	if len(bootstrapIPs) > 0 {
		if resolveMode != resolveDisabled {
			// Re-resolution enabled: extract host:port from the URL and create
			// a hostResolver. The transport's DialContext will call hr.Addr()
			// whenever a new TCP connection is needed.
			host, port, _ := extractURLHostPort(rawURL)
			if host != "" {
				hr := newHostResolver(host, port, bootstrapIPs, ipFamily, resolveMode, renewPercent, logger)
				if hr != nil {
					client.resolver = hr
					transport.DialContext = makeDialerFromResolver(hr)
				} else {
					// Numeric IP or no-bootstrap: fall back to plain bootstrap dialer.
					transport.DialContext = makeBootstrapDialer(bootstrapIPs, ipFamily)
				}
			}
		} else {
			// resolveDisabled: re-resolve via bootstrap on each new TCP connection
			// (current behaviour preserved).
			transport.DialContext = makeBootstrapDialer(bootstrapIPs, ipFamily)
		}
	}

	return client, nil
}

// extractURLHostPort extracts the hostname and port from a URL string.
// When no explicit port is present the scheme default is used (443 for https,
// 80 for http). Returns empty strings on parse failure.
func extractURLHostPort(rawURL string) (host, port, scheme string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", ""
	}
	host = u.Hostname()
	port = u.Port()
	scheme = u.Scheme
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host, port, scheme
}

// Query sends a DNS query via DoH POST and returns the response.
// Per RFC 8484: POST with Content-Type: application/dns-message,
// body = raw DNS wire format with ID set to 0.
//
// If the first request fails with an EOF error (idle keep-alive connection
// closed by the server), a single retry is performed. net/http does not
// automatically retry POST requests because POST is not idempotent.
func (c *DoHClient) Query(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	// RFC 8484 section 4.1: DNS ID must be 0 in wire format. Work on a copy
	// so the caller's message keeps its ID.
	queryMsg := msg.Copy()
	queryMsg.ID = 0
	// Nil Data so Pack allocates a fresh buffer; the Copy shares the
	// underlying Data slice with msg, and packing two copies concurrently
	// would race on that backing array.
	queryMsg.Data = nil

	if err := queryMsg.Pack(); err != nil {
		return nil, fmt.Errorf("pack DNS query: %w", err)
	}
	// Pack allocated this buffer above (Data was nil'd) and queryMsg is a local
	// that is never read again, so the bytes can be handed over directly. The
	// DoH body is the bare message, without the length prefix of Data.
	wireQuery := dnsmsg.Wire(queryMsg)

	resp, err := c.doPost(ctx, wireQuery)
	if err != nil {
		// net/http does not retry POST on EOF (POST is not idempotent by the
		// HTTP spec). When a keep-alive connection is reused but the server has
		// already closed its end, we get io.ErrUnexpectedEOF. Retry once if the
		// context is still valid.
		if isEOFError(err) && ctx.Err() == nil {
			resp, err = c.doPost(ctx, wireQuery)
		}
		if err != nil {
			return nil, shortHTTPError(err)
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}

	body, err := dnsmsg.ReadWire(resp.Body, 65535)
	if err != nil {
		return nil, fmt.Errorf("read DoH response: %w", err)
	}

	dnsResp := &dns.Msg{Data: body}
	if err := dnsResp.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack DoH response: %w", err)
	}

	// Restore original ID. Also clear Data so the caller always has a
	// consistent message: struct fields authoritative, wire bytes generated
	// on demand by the next Pack/WriteTo call.
	dnsResp.ID = msg.ID
	dnsResp.Data = nil
	dnsmsg.SettleTTLs(dnsResp, httpAge(resp.Header))

	return dnsResp, nil
}

// httpAge returns the seconds an HTTP cache has held a response, from its Age
// header: 0 without one or when it is not a number (RFC 9111 section 5.1, by
// which the first of several values counts).
func httpAge(h http.Header) uint32 {
	first, _, _ := strings.Cut(h.Get("Age"), ",")
	age, err := strconv.ParseUint(strings.TrimSpace(first), 10, 31)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0
	}
	return uint32(age) // the largest value when out of range
}

// doPost constructs and sends an HTTP POST request to the DoH endpoint.
// The caller must close the response body when err is nil.
func (c *DoHClient) doPost(ctx context.Context, wireQuery []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, fmt.Errorf("create HTTP request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	return c.httpClient.Do(req)
}

// isEOFError reports whether err is an EOF or unexpected-EOF on the connection.
func isEOFError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// shortHTTPError strips the request URL from a *url.Error returned by net/http.
// The URL is already present in DoHClient.String(), so including it again in the
// error message creates redundant log output. For other error types the original
// error is returned unchanged.
func shortHTTPError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s: %w", urlErr.Op, urlErr.Err)
	}
	return err
}

// Close implements Client by releasing the HTTP transport's idle connections.
func (c *DoHClient) Close() {
	if t, ok := c.httpClient.Transport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
}

// NegotiatedTLS summarises the most recent TLS handshake, e.g.
// "v1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256"; "" before the first.
func (c *DoHClient) NegotiatedTLS() string { return c.tls.negotiated() }

func (c *DoHClient) String() string {
	return c.url
}
