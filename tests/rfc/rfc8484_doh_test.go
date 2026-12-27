// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/testutil/testproxy"
)

// -- RFC 8484: DNS-over-HTTPS --

const mediaType = "application/dns-message"

// startDoHProxy is startProxy with a DoH listener over plain HTTP; it returns
// the listener's URL.
func startDoHProxy(t *testing.T, answer answerFunc, edit func(*config.Config)) (string, *testutil.Upstream) {
	t.Helper()
	port := testutil.FreePort(t)
	_, up := startProxy(t, answer, func(c *config.Config) {
		c.Downstream.DoH.Enabled = true
		c.Downstream.DoH.ListenAddresses = []string{"127.0.0.1"}
		c.Downstream.DoH.Port = port
		c.Downstream.DoH.UsePlaintextHTTP = true
		if edit != nil {
			edit(c)
		}
	})
	return fmt.Sprintf("http://127.0.0.1:%d/dns-query", port), up
}

// doHTTP sends an HTTP request with one header and returns the reply and body.
func doHTTP(t *testing.T, method, url string, body []byte, header, value string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(header, value)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

// wire packs a query for name with the given ID.
func wire(t *testing.T, name string, id uint16) []byte {
	t.Helper()
	q := makeQuery(name, dns.TypeA)
	q.ID = id
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	return dnsmsg.Wire(q)
}

// wantDoH checks the status and media type and returns the DNS reply.
func wantDoH(t *testing.T, resp *http.Response, body []byte) *dns.Msg {
	t.Helper()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != mediaType {
		t.Fatalf("HTTP %d, Content-Type %q, want 200 and %s", resp.StatusCode, resp.Header.Get("Content-Type"), mediaType)
	}
	m := new(dns.Msg)
	dnsmsg.SetWire(m, body)
	if err := m.Unpack(); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestRFC8484_S4_1_Methods: POST and GET give the same answer, with the ID of
// the query, also from the cache. The ID is 0 for a client that follows the
// advice of section 4.1.
func TestRFC8484_S4_1_Methods(t *testing.T) {
	t.Parallel()
	base, up := startDoHProxy(t, answers(hostA), nil)
	for _, id := range []uint16{0, 4242} {
		q := wire(t, "host.example.", id)
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			url, body, header := base, q, "Content-Type"
			if method == http.MethodGet {
				url, body, header = base+"?dns="+base64.RawURLEncoding.EncodeToString(q), nil, "Accept"
			}
			resp, data := doHTTP(t, method, url, body, header, mediaType)
			m := wantDoH(t, resp, data)
			wantAnswer(t, m, hostA)
			if m.ID != id {
				t.Errorf("%s: reply ID %d, want %d", method, m.ID, id)
			}
		}
	}
	wantCalls(t, up, 1)
}

// TestRFC8484_S4_2_1_DNSErrorsAreHTTP200: a valid DNS reply is a successful
// HTTP reply, whatever its rcode.
func TestRFC8484_S4_2_1_DNSErrorsAreHTTP200(t *testing.T) {
	t.Parallel()
	base, _ := startDoHProxy(t, nxdomain, nil)
	resp, data := doHTTP(t, http.MethodPost, base, wire(t, "missing.example.", 0), "Content-Type", mediaType)
	if m := wantDoH(t, resp, data); m.Rcode != dns.RcodeNameError {
		t.Errorf("rcode %s, want NXDOMAIN", dns.RcodeToString[m.Rcode])
	}
}

// TestRFC8484_S5_1_Freshness: an HTTP cache may keep a reply for its lowest
// answer TTL, or for the SOA MINIMUM when there is no answer; a failure is not
// kept.
func TestRFC8484_S5_1_Freshness(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		answer answerFunc
		want   string
	}{
		"lowest TTL":  {answers("host.example. 300 IN CNAME a.example.", "a.example. 128 IN A 192.0.2.1"), "public, max-age=128"},
		"SOA MINIMUM": {nxdomain, "public, max-age=60"},
		"failure": {func(q *dns.Msg, _ string) *dns.Msg {
			resp := dnsmsg.NewReply(q)
			resp.Rcode = dns.RcodeServerFailure
			return resp
		}, "no-store"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base, _ := startDoHProxy(t, tc.answer, func(c *config.Config) { c.Cache.NegativeMinTTL = 0 })
			resp, data := doHTTP(t, http.MethodPost, base, wire(t, "host.example.", 0), "Content-Type", mediaType)
			wantDoH(t, resp, data)
			if got := resp.Header.Get("Cache-Control"); got != tc.want {
				t.Errorf("Cache-Control %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRFC8484_S4_BadRequests: requests that are not DoH queries get an HTTP
// error and are not sent upstream.
func TestRFC8484_S4_BadRequests(t *testing.T) {
	t.Parallel()
	base, up := startDoHProxy(t, answers(hostA), nil)
	q := wire(t, "host.example.", 0)
	for name, tc := range map[string]struct {
		method, url   string
		body          []byte
		header, value string
		status        int
	}{
		"method":            {http.MethodPut, base, q, "Content-Type", mediaType, http.StatusMethodNotAllowed},
		"media type":        {http.MethodPost, base, q, "Content-Type", "text/plain", http.StatusUnsupportedMediaType},
		"base64url":         {http.MethodGet, base + "?dns=%21%21", nil, "Accept", mediaType, http.StatusBadRequest},
		"message too short": {http.MethodPost, base, q[:5], "Content-Type", mediaType, http.StatusBadRequest},
	} {
		if resp, _ := doHTTP(t, tc.method, tc.url, tc.body, tc.header, tc.value); resp.StatusCode != tc.status {
			t.Errorf("%s: HTTP %d, want %d", name, resp.StatusCode, tc.status)
		}
	}
	wantCalls(t, up, 0)
}

// TestRFC8484_Upstream: DNSieve as a DoH client sends ID 0 (section 4.1) and
// takes the HTTP Age off the TTLs it gets (section 5.1).
func TestRFC8484_Upstream(t *testing.T) {
	t.Parallel()
	up := testutil.StartUpstream(t, answers(hostA))
	seen := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Method + " " + r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		dnsmsg.SetWire(q, body)
		if q.Unpack() != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := up.Handler("doh")(q)
		_ = resp.Pack()
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Age", "100")
		_, _ = w.Write(dnsmsg.Wire(resp))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testutil.SelfSignedCert(t).TLS}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	verify := false
	cfg := testproxy.Config(t)
	cfg.Upstream = []config.UpstreamServer{{Address: srv.URL + "/dns-query", Protocol: "doh", TLS: &config.ClientTLS{VerifyCertificates: &verify}}}
	m := exchange(t, "udp", testproxy.Start(t, cfg), makeQuery("host.example.", dns.TypeA))
	wantAnswer(t, m, hostA)
	if ttl := m.Answer[0].Header().TTL; ttl != 200 {
		t.Errorf("TTL %d, want 300 less the Age of 100", ttl)
	}
	if got := <-seen; got != "POST "+mediaType {
		t.Errorf("request %q, want POST %s", got, mediaType)
	}
	if id := lastQuery(t, up).Msg.ID; id != 0 {
		t.Errorf("query ID %d, want 0", id)
	}
}
