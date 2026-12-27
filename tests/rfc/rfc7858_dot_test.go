// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"crypto/tls"
	"fmt"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/testutil/testproxy"
)

// -- RFC 7858 / RFC 8310: DNS-over-TLS --

// startDoTProxy is startProxy with a DoT listener too. The function it returns
// sends a query over DoT, always on the same connection.
func startDoTProxy(t *testing.T, answer answerFunc, edit func(*config.Config)) (string, func(*dns.Msg) *dns.Msg, *testutil.Upstream) {
	t.Helper()
	cert := testutil.SelfSignedCert(t)
	port := testutil.FreePort(t)
	addr, up := startProxy(t, answer, func(c *config.Config) {
		c.Downstream.TLS.CertBase64, c.Downstream.TLS.KeyBase64 = cert.CertB64, cert.KeyB64
		c.Downstream.DoT.Enabled = true
		c.Downstream.DoT.ListenAddresses = []string{"127.0.0.1"}
		c.Downstream.DoT.Port = port
		if edit != nil {
			edit(c)
		}
	})
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{RootCAs: cert.Pool})
	if err != nil {
		t.Fatalf("DoT: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return addr, func(q *dns.Msg) *dns.Msg {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		m, err := testutil.ExchangeStream(conn, q)
		if err != nil {
			t.Fatalf("DoT query: %v", err)
		}
		return m
	}, up
}

// startProxyDoTUpstream is startProxy with a DoT upstream, whose certificate
// DNSieve accepts unless edit says otherwise.
func startProxyDoTUpstream(t *testing.T, answer answerFunc, edit func(*config.Config)) (string, *testutil.Upstream) {
	t.Helper()
	up := testutil.StartUpstream(t, answer)
	cert := testutil.SelfSignedCert(t)
	dot := testutil.StartDoTServer(t, &tls.Config{Certificates: []tls.Certificate{cert.TLS}}, up.Handler("dot"), nil)
	verify := false
	cfg := testproxy.Config(t)
	cfg.Upstream = []config.UpstreamServer{{Address: dot, Protocol: "dot", TLS: &config.ClientTLS{VerifyCertificates: &verify}}}
	if edit != nil {
		edit(cfg)
	}
	return testproxy.Start(t, cfg), up
}

// TestRFC7858_S3_3_Listener: queries are framed with a 2-octet length, and
// several may use one connection (section 3.4).
func TestRFC7858_S3_3_Listener(t *testing.T) {
	t.Parallel()
	_, dot, up := startDoTProxy(t, answers(hostA), nil)
	for range 3 {
		q := makeQuery("host.example.", dns.TypeA)
		m := dot(q)
		if m.ID != q.ID {
			t.Errorf("reply ID %d, want %d", m.ID, q.ID)
		}
		wantAnswer(t, m, hostA)
	}
	wantCalls(t, up, 1)
}

// TestRFC7858_Upstream: a DoT upstream is asked over TLS.
func TestRFC7858_Upstream(t *testing.T) {
	t.Parallel()
	addr, up := startProxyDoTUpstream(t, answers(hostA), nil)
	for range 2 {
		wantAnswer(t, exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA)), hostA)
	}
	wantCalls(t, up, 1)
}

// TestRFC8310_S5_StrictPrivacy: with certificate checks on, the default, an
// upstream that cannot be authenticated is not sent the query (section 5).
func TestRFC8310_S5_StrictPrivacy(t *testing.T) {
	t.Parallel()
	addr, up := startProxyDoTUpstream(t, answers(hostA), func(c *config.Config) { c.Upstream[0].TLS = nil })
	if m := exchange(t, "udp", addr, makeQuery("host.example.", dns.TypeA)); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode %s, want SERVFAIL", dns.RcodeToString[m.Rcode])
	}
	wantCalls(t, up, 0)
}
