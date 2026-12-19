// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

func policy(t *testing.T, s tlspolicy.Settings) *tlspolicy.Policy {
	t.Helper()
	p, _, err := tlspolicy.Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Servers standing in for upstreams with older TLS stacks.
var (
	tls12Server     = func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	classicalServer = func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	defaultServer   = func(*tls.Config) {}
)

// startPolicyDoTServer is a DoT server whose TLS config tweak adjusts.
func startPolicyDoTServer(t *testing.T, tweak func(*tls.Config)) string {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{testutil.SelfSignedCert(t).TLS}}
	tweak(cfg)
	return testutil.StartDoTServer(t, cfg, makeSuccessResponse, nil)
}

// startPolicyDoHServer is a DoH server whose TLS config tweak adjusts.
func startPolicyDoHServer(t *testing.T, tweak func(*tls.Config)) string {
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
		resp := makeSuccessResponse(q)
		if err := resp.Pack(); err != nil {
			http.Error(w, "pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(dnsmsg.Wire(resp))
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testutil.SelfSignedCert(t).TLS}}
	tweak(srv.TLS)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query"
}

type tlsClient interface {
	Client
	NegotiatedTLS() string
}

func newPolicyClient(t *testing.T, proto, addr string, p *tlspolicy.Policy) tlsClient {
	t.Helper()
	c, err := NewClient(config.UpstreamServer{Address: addr, Protocol: proto}, TLSOptions{SkipVerify: true, Policy: p}, nil, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c.(tlsClient)
}

func TestUpstreamTLSPolicy_ProfilesAgainstServers(t *testing.T) {
	tests := []struct {
		name    string
		server  func(*tls.Config)
		profile string
		ok      bool
		want    string // fragment of the negotiated summary
	}{
		{"default client, default server", defaultServer, "", true, "v1.3, X25519MLKEM768"},
		{"pqc, default server", defaultServer, "pqc", true, "X25519MLKEM768"},
		{"pqc, classical-only server", classicalServer, "pqc", false, ""},
		{"modern, classical-only server", classicalServer, "modern", true, "v1.3, X25519"},
		{"modern, TLS 1.2-only server", tls12Server, "modern", false, ""},
		{"legacy, TLS 1.2-only server", tls12Server, "legacy", true, "v1.2"},
	}
	for _, proto := range []string{"dot", "doh"} {
		for _, tt := range tests {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				var addr string
				if proto == "dot" {
					addr = startPolicyDoTServer(t, tt.server)
				} else {
					addr = startPolicyDoHServer(t, tt.server)
				}
				var p *tlspolicy.Policy
				if tt.profile != "" {
					p = policy(t, tlspolicy.Settings{Profile: tt.profile})
				}
				c := newPolicyClient(t, proto, addr, p)
				_, err := c.Query(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA))
				if (err == nil) != tt.ok {
					t.Fatalf("err=%v, want ok=%v", err, tt.ok)
				}
				if tt.ok && !strings.Contains(c.NegotiatedTLS(), tt.want) {
					t.Errorf("NegotiatedTLS()=%q, want %q", c.NegotiatedTLS(), tt.want)
				}
				if !tt.ok && c.NegotiatedTLS() != "" {
					t.Errorf("NegotiatedTLS()=%q after a failed handshake", c.NegotiatedTLS())
				}
			})
		}
	}
}

// A policy changes only the policy fields, keeping SNI, certificate
// checking, session resumption and the handshake recorder.
func TestUpstreamTLSPolicy_KeepsBaseSettings(t *testing.T) {
	o := TLSOptions{Policy: policy(t, tlspolicy.Settings{Profile: "legacy"})}
	dot, err := NewDoTClient("dns.example:853", o, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dot.Close()
	doh, err := NewDoHClient("https://dns.example/dns-query", o, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer doh.Close()
	for name, cfg := range map[string]*tls.Config{"dot": dot.tlsConfig, "doh": clientTLSConfig(doh)} {
		if cfg.MinVersion != tls.VersionTLS12 || len(cfg.CipherSuites) == 0 {
			t.Errorf("%s: policy not applied: %x %v", name, cfg.MinVersion, cfg.CipherSuites)
		}
		if cfg.InsecureSkipVerify || cfg.ClientSessionCache == nil || cfg.VerifyConnection == nil {
			t.Errorf("%s: base settings lost", name)
		}
	}
	if dot.tlsConfig.ServerName != "dns.example" {
		t.Errorf("DoT ServerName=%q", dot.tlsConfig.ServerName)
	}
}

// NewResolver gives each upstream the TLS settings its config names: its own
// tls table over upstream_settings.tls.
func TestUpstreamTLSPolicy_NewResolverUsesConfig(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.UpstreamSettings.TLS = config.ClientTLS{Settings: tlspolicy.Settings{Profile: "legacy"}}
	off := false
	cfg.Upstream = []config.UpstreamServer{
		{Address: "a.example:853", Protocol: "dot", TLS: &config.ClientTLS{Settings: tlspolicy.Settings{Profile: "pqc"}}},
		{Address: "b.example:853", Protocol: "dot", TLS: &config.ClientTLS{VerifyCertificates: &off, CertSHA256: []string{tlspolicy.Fingerprint([32]byte{1})}}},
		{Address: "https://c.example/dns-query", Protocol: "doh"},
		{Address: "127.0.0.1:53", Protocol: "udp"},
	}
	r, err := NewResolver(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got := r.ups[0].servers[0].client.(*DoTClient).tlsConfig.CurvePreferences; len(got) != 3 {
		t.Errorf("upstream[0] groups %v, want the 3 post-quantum hybrids", got)
	}
	b := r.ups[1].servers[0].client.(*DoTClient)
	if b.tlsConfig.MinVersion != tls.VersionTLS12 || !b.tlsConfig.InsecureSkipVerify || len(b.tls.pins) != 1 || b.tls.pins[0] != [32]byte{1} {
		t.Errorf("upstream[1]: min version %x, skip verify %v, pins %x; want legacy, unverified, pinned",
			b.tlsConfig.MinVersion, b.tlsConfig.InsecureSkipVerify, b.tls.pins)
	}
	if r.ups[0].servers[0].client.(*DoTClient).tlsConfig.InsecureSkipVerify || clientTLSConfig(r.ups[2].servers[0].client.(*DoHClient)).InsecureSkipVerify {
		t.Error("verification off for an upstream that did not turn it off")
	}
	if got := clientTLSConfig(r.ups[2].servers[0].client.(*DoHClient)).MinVersion; got != tls.VersionTLS12 {
		t.Errorf("upstream[2] min version %x, want TLS 1.2 (legacy)", got)
	}

	cfg.Upstream[0].TLS = &config.ClientTLS{Settings: tlspolicy.Settings{Profile: "bogus"}}
	if _, err := NewResolver(cfg, nil); err == nil || !strings.Contains(err.Error(), "upstream a.example:853: tls: profile") {
		t.Errorf("err=%v, want the invalid policy reported", err)
	}
	cfg.Upstream[0].TLS = &config.ClientTLS{CertSHA256: []string{"12"}}
	if _, err := NewResolver(cfg, nil); err == nil || !strings.Contains(err.Error(), "upstream a.example:853: tls: cert_sha256[0]") {
		t.Errorf("err=%v, want the invalid pin reported", err)
	}
}

func TestUpstreamTLSPolicy_Whitelist(t *testing.T) {
	wcfg := &config.WhitelistConfig{Enabled: true, ResolverAddress: "w.example:853", ResolverProtocol: "dot"}
	wl, err := NewWhitelistResolver(wcfg, nil, TLSOptions{Policy: policy(t, tlspolicy.Settings{Profile: "pqc"})}, nil, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wl.client.Close()
	if got := wl.client.(*DoTClient).tlsConfig.CurvePreferences; len(got) != 3 {
		t.Errorf("groups %v, want the 3 post-quantum hybrids", got)
	}
	wl2, err := NewWhitelistResolver(wcfg, nil, TLSOptions{}, nil, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wl2.client.Close()
	if got := wl2.client.(*DoTClient).tlsConfig; got.MinVersion != tls.VersionTLS13 || got.InsecureSkipVerify {
		t.Errorf("zero TLSOptions: min version %x, skip verify %v; want the modern default, verified", got.MinVersion, got.InsecureSkipVerify)
	}
}

// Each handshake is logged at debug level with what it negotiated.
func TestUpstreamTLSPolicy_DebugLog(t *testing.T) {
	var buf testutil.SyncBuffer
	logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "debug", Synchronous: true}, "test")
	addr := startPolicyDoTServer(t, defaultServer)
	c, err := NewDoTClient(addr, TLSOptions{SkipVerify: true}, "auto", resolveDisabled, 0, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Query(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Upstream "+addr+" TLS: v1.3, X25519MLKEM768") {
		t.Errorf("log %q lacks the handshake line", buf.String())
	}
}

// TestUpstreamTLSPolicy_WeakWarning pins that a handshake the "all" profile
// lets fall back to weak options is logged as a warning, without debug
// logging, and that a strong one is not.
func TestUpstreamTLSPolicy_WeakWarning(t *testing.T) {
	const weakSuite = tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
	for _, tc := range []struct {
		name       string
		server     func(*tls.Config)
		want, tail string // the warning starts with want and ends with tail
	}{
		{"TLS 1.0", func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
		}, "uses weak TLS: v1.0, ", "_CBC_SHA\n"},
		{"CBC suite", func(c *tls.Config) {
			c.MaxVersion = tls.VersionTLS12
			c.CipherSuites = []uint16{weakSuite}
		}, "uses weak TLS: v1.2, ", "_CBC_SHA (no FS or AEAD)\n"},
		{"TLS 1.3", defaultServer, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf testutil.SyncBuffer
			logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "info", Synchronous: true}, "test")
			addr := startPolicyDoTServer(t, tc.server)
			c, err := NewDoTClient(addr, TLSOptions{SkipVerify: true, Policy: policy(t, tlspolicy.Settings{Profile: "all"})}, "auto", resolveDisabled, 0, logger)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := c.Query(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)); err != nil {
				t.Fatal(err)
			}
			got := buf.String()
			if tc.want == "" {
				if strings.Contains(got, "weak TLS") {
					t.Errorf("strong handshake logged as weak: %q", got)
				}
				return
			}
			if !strings.Contains(got, "WARN") || !strings.Contains(got, "Upstream "+addr+" "+tc.want) || !strings.Contains(got, tc.tail) {
				t.Errorf("log %q lacks the warning %q ... %q", got, tc.want, tc.tail)
			}
		})
	}
}

func TestNewTLSOptions(t *testing.T) {
	off, on := false, true
	pin := tlspolicy.Fingerprint([32]byte{7})
	o, err := NewTLSOptions(config.ClientTLS{})
	if err != nil || o.SkipVerify || o.Pins != nil || o.Policy == nil || o.Policy.Profile != "modern" {
		t.Errorf("zero table: %+v %v, want verified, unpinned, modern", o, err)
	}
	o, err = NewTLSOptions(config.ClientTLS{Settings: tlspolicy.Settings{Profile: "pqc"}, VerifyCertificates: &off, CertSHA256: []string{pin, strings.ToLower(strings.ReplaceAll(pin, ":", ""))}})
	if err != nil || !o.SkipVerify || len(o.Pins) != 2 || o.Pins[0] != [32]byte{7} || o.Pins[1] != [32]byte{7} || o.Policy.Profile != "pqc" {
		t.Errorf("full table: %+v %v", o, err)
	}
	if o, err = NewTLSOptions(config.ClientTLS{VerifyCertificates: &on}); err != nil || o.SkipVerify {
		t.Errorf("verify on: %+v %v", o, err)
	}
	if _, err = NewTLSOptions(config.ClientTLS{Settings: tlspolicy.Settings{Profile: "x"}}); err == nil {
		t.Error("invalid profile accepted")
	}
	if _, err = NewTLSOptions(config.ClientTLS{CertSHA256: []string{"AB"}}); err == nil || !strings.Contains(err.Error(), "cert_sha256[0]") {
		t.Errorf("invalid pin: err=%v", err)
	}
}

func TestMatchPins(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	sum := sha256.Sum256(cd.TLS.Leaf.Raw)
	certs := []*x509.Certificate{cd.TLS.Leaf}
	if err := matchPins(certs, [][32]byte{{1}, sum}); err != nil {
		t.Errorf("second pin matches: %v", err)
	}
	err := matchPins(certs, [][32]byte{{1}})
	if err == nil || !strings.Contains(err.Error(), tlspolicy.Fingerprint(sum)) || !strings.Contains(err.Error(), "is not in cert_sha256") {
		t.Errorf("err=%v, want the server's fingerprint in the message", err)
	}
	if err := matchPins(nil, [][32]byte{sum}); err == nil {
		t.Error("no certificate matched a pin")
	}
}

// pinServer is a DoT or DoH server with a self-signed certificate; it
// returns the address and the certificate.
func pinServer(t *testing.T, proto string) (addr string, leaf *x509.Certificate) {
	t.Helper()
	tweak := func(c *tls.Config) { leaf = c.Certificates[0].Leaf }
	if proto == "dot" {
		return startPolicyDoTServer(t, tweak), leaf
	}
	return startPolicyDoHServer(t, tweak), leaf
}

// A pinned upstream with verification off connects when, and only when, its
// self-signed certificate matches a pin; the host name is not checked.
func TestUpstreamTLS_PinnedSelfSigned(t *testing.T) {
	for _, proto := range []string{"dot", "doh"} {
		addr, leaf := pinServer(t, proto)
		sum := sha256.Sum256(leaf.Raw)
		tests := []struct {
			name string
			pins [][32]byte
			ok   bool
		}{
			{"matching pin", [][32]byte{sum}, true},
			{"one of several pins", [][32]byte{{9}, sum}, true},
			{"wrong pin", [][32]byte{{9}}, false},
			{"no pin", nil, true},
		}
		for _, tt := range tests {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				c := newPinnedClient(t, proto, addr, TLSOptions{SkipVerify: true, Pins: tt.pins})
				_, err := c.Query(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA))
				if (err == nil) != tt.ok {
					t.Fatalf("err=%v, want ok=%v", err, tt.ok)
				}
				if !tt.ok {
					if !strings.Contains(err.Error(), "is not in cert_sha256") || !strings.Contains(err.Error(), tlspolicy.Fingerprint(sum)) {
						t.Errorf("err=%v, want the pin mismatch with the server's fingerprint", err)
					}
					if c.NegotiatedTLS() != "" {
						t.Errorf("NegotiatedTLS()=%q after a refused certificate", c.NegotiatedTLS())
					}
				}
			})
		}
	}
}

// With verification on, a pin is checked as well as the chain: an untrusted
// certificate fails even when it matches, and a trusted one must match too.
func TestUpstreamTLS_PinnedAndVerified(t *testing.T) {
	for _, proto := range []string{"dot", "doh"} {
		addr, leaf := pinServer(t, proto)
		sum := sha256.Sum256(leaf.Raw)
		pool := x509.NewCertPool()
		pool.AddCert(leaf)

		tests := []struct {
			name    string
			trusted bool
			pins    [][32]byte
			want    string // "" for success, else an error fragment
		}{
			{"untrusted, matching pin", false, [][32]byte{sum}, "certificate"},
			{"trusted, matching pin", true, [][32]byte{sum}, ""},
			{"trusted, wrong pin", true, [][32]byte{{9}}, "is not in cert_sha256"},
			{"trusted, no pin", true, nil, ""},
		}
		for _, tt := range tests {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				c := newPinnedClient(t, proto, addr, TLSOptions{Pins: tt.pins})
				if tt.trusted {
					clientTLSConfig(c).RootCAs = pool
				}
				_, err := c.Query(context.Background(), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA))
				if tt.want == "" && err != nil {
					t.Fatalf("err=%v, want success", err)
				}
				if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
					t.Fatalf("err=%v, want %q", err, tt.want)
				}
			})
		}
	}
}

// A resumed TLS session is checked against the pins too: the session
// carries the certificate of the handshake that created it.
func TestUpstreamTLS_PinCheckedOnResumption(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cd.TLS}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				_, _ = c.Read(make([]byte, 1)) // keeps the conn open until the client closes
			}()
		}
	}()
	cfg, state := newUpstreamTLSConfig("test", "127.0.0.1", TLSOptions{SkipVerify: true, Pins: [][32]byte{sha256.Sum256(cd.TLS.Leaf.Raw)}}, nil)
	dial := func() (tls.ConnectionState, error) {
		c, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer c.Close()
		// A TLS 1.3 ticket arrives after the handshake; a read collects it.
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = c.Read(make([]byte, 1))
		return c.ConnectionState(), nil
	}
	if _, err := dial(); err != nil {
		t.Fatalf("first handshake: %v", err)
	}
	cs, err := dial()
	if err != nil || !cs.DidResume {
		t.Fatalf("second handshake: resumed=%v err=%v, want a resumed session", cs.DidResume, err)
	}
	// The same cached session no longer passes once its certificate is not
	// pinned.
	state.pins = [][32]byte{{9}}
	if _, err := dial(); err == nil || !strings.Contains(err.Error(), "is not in cert_sha256") {
		t.Errorf("resumed handshake with a wrong pin: err=%v, want the pin mismatch", err)
	}
}

func newPinnedClient(t *testing.T, proto, addr string, o TLSOptions) tlsClient {
	t.Helper()
	c, err := NewClient(config.UpstreamServer{Address: addr, Protocol: proto}, o, nil, "auto", resolveDisabled, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c.(tlsClient)
}

// clientTLSConfig is the tls.Config a DoT or DoH client dials with.
func clientTLSConfig(c tlsClient) *tls.Config {
	switch c := c.(type) {
	case *DoTClient:
		return c.tlsConfig
	case *DoHClient:
		return c.httpClient.Transport.(*http.Transport).TLSClientConfig
	}
	return nil
}
