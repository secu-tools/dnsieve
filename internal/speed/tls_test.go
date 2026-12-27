// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package speed

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// noVerify is a tls table that turns certificate verification off, for
// tests against local servers with self-signed certificates.
var noVerify = config.ClientTLS{VerifyCertificates: new(bool)}

// tls12DoHServer answers every DoH query with NOERROR over TLS 1.2 only.
func tls12DoHServer(t *testing.T) string {
	t.Helper()
	return dohServer(t, &tls.Config{MaxVersion: tls.VersionTLS12})
}

// dohServer answers every DoH query with NOERROR, using srvTLS.
func dohServer(t *testing.T, srvTLS *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body bytes.Buffer
		_, _ = body.ReadFrom(r.Body)
		q := new(dns.Msg)
		dnsmsg.SetWire(q, body.Bytes())
		if err := q.Unpack(); err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := dnsmsg.NewReply(q)
		if err := resp.Pack(); err != nil {
			http.Error(w, "pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsmsg.Wire(resp))
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query"
}

// The speed test uses each upstream's configured policy, and reports what
// the handshake negotiated.
func TestRunTargets_UsesUpstreamTLSPolicy(t *testing.T) {
	addr := tls12DoHServer(t)
	targets := []Target{{Domain: "example.com", Types: []uint16{dns.TypeA}}}
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "doh"}}}

	cfg.UpstreamSettings.TLS = config.ClientTLS{Settings: tlspolicy.Settings{Profile: "modern"}, VerifyCertificates: new(bool)}
	r := runTargets(t.Context(), cfg, targets)[0]
	if r.SuccessCount != 0 || r.TLS != "" {
		t.Errorf("modern vs a TLS 1.2 server: success=%d TLS=%q, want a failure", r.SuccessCount, r.TLS)
	}

	cfg.UpstreamSettings.TLS.Profile = "legacy"
	r = runTargets(t.Context(), cfg, targets)[0]
	if r.SuccessCount != 1 || !strings.HasPrefix(r.TLS, "v1.2, ") {
		t.Errorf("legacy: success=%d TLS=%q errors=%v", r.SuccessCount, r.TLS, r.Errors)
	}

	// The upstream's own table overrides the global one.
	cfg.Upstream[0].TLS = &config.ClientTLS{Settings: tlspolicy.Settings{Profile: "pqc"}}
	if r = runTargets(t.Context(), cfg, targets)[0]; r.SuccessCount != 0 {
		t.Errorf("pqc upstream vs a TLS 1.2 server succeeded: %q", r.TLS)
	}
}

func TestCreateClient_InvalidTLSPolicy(t *testing.T) {
	srv := config.UpstreamServer{Address: "https://dns.example/dns-query", Protocol: "doh"}
	if _, err := createClient(srv, config.ClientTLS{Settings: tlspolicy.Settings{Profile: "nope"}}, nil, "auto"); err == nil || !strings.Contains(err.Error(), "tls: profile") {
		t.Errorf("err=%v", err)
	}
	if _, err := createClient(srv, config.ClientTLS{CertSHA256: []string{"12"}}, nil, "auto"); err == nil || !strings.Contains(err.Error(), "tls: cert_sha256[0]") {
		t.Errorf("err=%v", err)
	}
	// A udp upstream has no TLS; its tls table is not compiled.
	srv = config.UpstreamServer{Address: "127.0.0.1:53", Protocol: "udp"}
	c, err := createClient(srv, config.ClientTLS{Settings: tlspolicy.Settings{Profile: "nope"}}, nil, "auto")
	if err != nil {
		t.Fatalf("udp: %v", err)
	}
	c.Close()
}

func TestPrintServerResult_TLSLine(t *testing.T) {
	r := ServerResult{Address: "dns.example:853", Protocol: "dot", TLS: "v1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256"}
	got := captureFile(t, func(f *os.File) { printServerResult(f, &r) })
	if !strings.Contains(got, "  TLS:       v1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256\n") {
		t.Errorf("output lacks the TLS line:\n%s", got)
	}
	r.TLS = ""
	if got := captureFile(t, func(f *os.File) { printServerResult(f, &r) }); strings.Contains(got, "TLS:") {
		t.Errorf("TLS line printed without a handshake:\n%s", got)
	}
}

// The speed test checks a pinned upstream the way the proxy does.
func TestRunTargets_UsesCertPins(t *testing.T) {
	addr := dohServer(t, &tls.Config{})
	// httptest serves its own built-in certificate; read its fingerprint.
	var sum [32]byte
	probe := &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error { //nolint:gosec
		sum = sha256.Sum256(cs.PeerCertificates[0].Raw)
		return nil
	}}
	conn, err := tls.Dial("tcp", strings.TrimSuffix(strings.TrimPrefix(addr, "https://"), "/dns-query"), probe)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	pin := hex.EncodeToString(sum[:])

	targets := []Target{{Domain: "example.com", Types: []uint16{dns.TypeA}}}
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "doh"}}}

	cfg.Upstream[0].TLS = &config.ClientTLS{VerifyCertificates: new(bool), CertSHA256: []string{pin}}
	if r := runTargets(t.Context(), cfg, targets)[0]; r.SuccessCount != 1 {
		t.Errorf("matching pin: success=%d errors=%v", r.SuccessCount, r.Errors)
	}
	cfg.Upstream[0].TLS.CertSHA256 = []string{strings.Repeat("00", 32)}
	if r := runTargets(t.Context(), cfg, targets)[0]; r.SuccessCount != 0 {
		t.Error("a wrong pin connected")
	}
	// Verification is on by default, and the certificate is self-signed.
	cfg.Upstream[0].TLS = nil
	if r := runTargets(t.Context(), cfg, targets)[0]; r.SuccessCount != 0 {
		t.Error("an unverified self-signed certificate was accepted by default")
	}
}
