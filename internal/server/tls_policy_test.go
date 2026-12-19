// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// tlsListenerCfg is a config with the test certificate and the given
// listener policies.
func tlsListenerCfg(cd *testutil.Cert, shared tlspolicy.Settings, dot, doh *tlspolicy.Settings) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Downstream.TLS.CertBase64 = cd.CertB64
	cfg.Downstream.TLS.KeyBase64 = cd.KeyB64
	cfg.Downstream.TLS.Settings = shared
	cfg.Downstream.DoT.TLS = dot
	cfg.Downstream.DoH.TLS = doh
	return cfg
}

// startPolicyListener runs ServeDoT or ServeDoH on a free port with cfg and
// returns its address. Another process can take the port between FreePort
// and the bind (go test runs packages in parallel), and its server must not
// pass for the one under test, so it then tries another port.
func startPolicyListener(t *testing.T, proto string, cfg *config.Config, logger *logging.Logger) string {
	t.Helper()
	q := makeQuery("example.com", dns.TypeA)
	if logger == nil {
		logger = logging.NewStdoutOnly(logging.DefaultConfig(), "test-tls")
	}
	serve, enabled, addrs, port := ServeDoT, &cfg.Downstream.DoT.Enabled, &cfg.Downstream.DoT.ListenAddresses, &cfg.Downstream.DoT.Port
	if proto == "doh" {
		serve, enabled, addrs, port = ServeDoH, &cfg.Downstream.DoH.Enabled, &cfg.Downstream.DoH.ListenAddresses, &cfg.Downstream.DoH.Port
	}
	*enabled, *addrs = true, []string{"127.0.0.1"}
	var err error
	for range 5 {
		*port = downstreamFreePort(t)
		handler := newTestHandler(t, []*dns.Msg{makeNormalResp(q)})
		ctx, cancel := context.WithCancel(context.Background())
		served := make(chan error, 1)
		go func() { served <- serve(ctx, handler, cfg, logger) }()
		addr := fmt.Sprintf("127.0.0.1:%d", *port)
		if err = waitForListener(addr, handler, served); err == nil {
			t.Cleanup(func() {
				cancel()
				if err := <-served; err != nil {
					t.Errorf("%s listener: %v", proto, err)
				}
			})
			return addr
		}
		cancel()
	}
	t.Fatalf("%s listener did not start: %v", proto, err)
	return ""
}

// waitForListener waits until handler's own listener has accepted a
// connection to addr. It returns the listener's error when it stopped.
func waitForListener(addr string, handler *Handler, served <-chan error) error {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		// The connection counts against the handler's limits while open.
		for range 20 {
			if err == nil && handler.conns.total.Load() > 0 {
				return c.Close()
			}
			select {
			case stopped := <-served:
				if err == nil {
					c.Close()
				}
				return fmt.Errorf("stopped: %w", stopped)
			case <-time.After(5 * time.Millisecond):
			}
			if err != nil {
				break
			}
		}
		if err == nil {
			c.Close()
		}
	}
	return fmt.Errorf("%s did not accept a connection within 3s", addr)
}

// clientHandshake connects with a client limited by tweak.
func clientHandshake(cd *testutil.Cert, addr string, tweak func(*tls.Config)) (tls.ConnectionState, error) {
	cfg := &tls.Config{RootCAs: cd.Pool, ServerName: "127.0.0.1"}
	tweak(cfg)
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	return c.ConnectionState(), nil
}

var (
	tls12Client     = func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	classicalClient = func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	defaultClient   = func(*tls.Config) {}
)

func TestListenerTLSPolicy_ProfilesAgainstClients(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	tests := []struct {
		name    string
		profile string
		client  func(*tls.Config)
		ok      bool
		version uint16
	}{
		{"default profile, default client", "", defaultClient, true, tls.VersionTLS13},
		{"modern, TLS 1.2 client", "modern", tls12Client, false, 0},
		{"legacy, TLS 1.2 client", "legacy", tls12Client, true, tls.VersionTLS12},
		{"pqc, classical-only client", "pqc", classicalClient, false, 0},
		{"modern, classical-only client", "modern", classicalClient, true, tls.VersionTLS13},
		{"pqc, default client", "pqc", defaultClient, true, tls.VersionTLS13},
	}
	for _, proto := range []string{"dot", "doh"} {
		for _, tt := range tests {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				addr := startPolicyListener(t, proto, tlsListenerCfg(cd, tlspolicy.Settings{Profile: tt.profile}, nil, nil), nil)
				st, err := clientHandshake(cd, addr, tt.client)
				if (err == nil) != tt.ok {
					t.Fatalf("err=%v, want ok=%v", err, tt.ok)
				}
				if tt.ok && st.Version != tt.version {
					t.Errorf("negotiated %s, want %s", tls.VersionName(st.Version), tls.VersionName(tt.version))
				}
			})
		}
	}
}

// Each listener's own table replaces [tls]; without one it uses [tls].
func TestListenerTLSPolicy_PerListenerOverride(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	legacy := &tlspolicy.Settings{Profile: "legacy"}

	dot := startPolicyListener(t, "dot", tlsListenerCfg(cd, tlspolicy.Settings{Profile: "modern"}, legacy, nil), nil)
	if _, err := clientHandshake(cd, dot, tls12Client); err != nil {
		t.Errorf("DoT with its own legacy table refused TLS 1.2: %v", err)
	}
	doh := startPolicyListener(t, "doh", tlsListenerCfg(cd, tlspolicy.Settings{Profile: "modern"}, legacy, nil), nil)
	if _, err := clientHandshake(cd, doh, tls12Client); err == nil {
		t.Error("DoH without its own table accepted TLS 1.2 under the modern [tls] profile")
	}
}

// The DoH listener speaks HTTP/2, which RFC 8484 Section 5.2 recommends and
// DDR advertises, over TLS 1.3 and, under legacy, over TLS 1.2.
func TestListenerTLSPolicy_DoHNegotiatesHTTP2(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	for _, tc := range []struct {
		profile string
		client  func(*tls.Config)
	}{
		{"modern", defaultClient},
		{"legacy", tls12Client},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			addr := startPolicyListener(t, "doh", tlsListenerCfg(cd, tlspolicy.Settings{Profile: tc.profile}, nil, nil), nil)
			clientCfg := &tls.Config{RootCAs: cd.Pool}
			tc.client(clientCfg)
			client := &http.Client{
				Timeout:   5 * time.Second,
				Transport: &http.Transport{TLSClientConfig: clientCfg, ForceAttemptHTTP2: true},
			}
			q := makeQuery("example.com", dns.TypeA)
			if err := q.Pack(); err != nil {
				t.Fatal(err)
			}
			resp, err := client.Post("https://"+addr+"/dns-query", "application/dns-message", bytes.NewReader(dnsmsg.Wire(q)))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
				t.Errorf("proto=%s status=%d, want HTTP/2 200", resp.Proto, resp.StatusCode)
			}
		})
	}
}

func TestListenerTLSConfig_Errors(t *testing.T) {
	cd := testutil.SelfSignedCert(t) // ECDSA
	rsaOnly := tlspolicy.Settings{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}
	aes256Only := tlspolicy.Settings{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}}
	tests := []struct {
		name  string
		s     tlspolicy.Settings
		http2 bool
		want  string
	}{
		{"invalid profile", tlspolicy.Settings{Profile: "x"}, false, "tls policy: profile"},
		{"no suite for the certificate", rsaOnly, false, "no allowed TLS 1.2 cipher suite works with an ECDSA or Ed25519 certificate"},
		{"no HTTP/2 suite", aes256Only, true, "HTTP/2 with TLS 1.2 needs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := listenerTLSConfig(tlsListenerCfg(cd, tt.s, nil, nil), tt.s, "test", tt.http2, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err=%v, want %q", err, tt.want)
			}
		})
	}
	// Without HTTP/2 (DoT) the AES-256-only list is fine.
	if _, err := listenerTLSConfig(tlsListenerCfg(cd, aes256Only, nil, nil), aes256Only, "test", false, nil); err != nil {
		t.Errorf("DoT with AES-256 only: %v", err)
	}
	// A missing certificate is still reported first.
	cfg := config.DefaultConfig()
	if _, err := listenerTLSConfig(cfg, tlspolicy.Settings{}, "test", false, nil); err == nil || !strings.Contains(err.Error(), "TLS certificate and key are required") {
		t.Errorf("err=%v", err)
	}
}

// With debug logging, each client handshake is logged with what it
// negotiated.
func TestListenerTLSPolicy_DebugLog(t *testing.T) {
	cd := testutil.SelfSignedCert(t)
	var buf testutil.SyncBuffer
	logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "debug", Synchronous: true}, "test")
	addr := startPolicyListener(t, "dot", tlsListenerCfg(cd, tlspolicy.Settings{}, nil, nil), logger)
	if _, err := clientHandshake(cd, addr, defaultClient); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(buf.String(), "DoT client TLS: v1.3, X25519MLKEM768") {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks the handshake line: %q", buf.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestListenerTLSPolicy_WeakWarning pins that a client handshake on weak
// options, which only the "all" profile accepts, is logged as a warning on
// both listeners, and that a strong one is not.
func TestListenerTLSPolicy_WeakWarning(t *testing.T) {
	cd := testutil.SelfSignedCert(t) // ECDSA
	weakClient := func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
	}
	for proto, label := range map[string]string{"dot": "DoT", "doh": "DoH"} {
		t.Run(proto, func(t *testing.T) {
			var buf testutil.SyncBuffer
			logger := logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "info", Synchronous: true}, "test")
			addr := startPolicyListener(t, proto, tlsListenerCfg(cd, tlspolicy.Settings{Profile: "all"}, nil, nil), logger)

			if _, err := clientHandshake(cd, addr, defaultClient); err != nil {
				t.Fatal(err)
			}
			if _, err := clientHandshake(cd, addr, weakClient); err != nil {
				t.Fatal(err)
			}
			want := label + " client uses weak TLS: v1.2, "
			deadline := time.Now().Add(2 * time.Second)
			for !strings.Contains(buf.String(), want) {
				if time.Now().After(deadline) {
					t.Fatalf("log lacks %q: %q", want, buf.String())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !strings.Contains(buf.String(), "_CBC_SHA (no FS or AEAD)\n") {
				t.Errorf("warning lacks the (no FS or AEAD) note: %q", buf.String())
			}
			if n := strings.Count(buf.String(), "weak TLS"); n != 1 {
				t.Errorf("%d weak TLS warnings, want 1 (the TLS 1.3 handshake is not weak): %q", n, buf.String())
			}
		})
	}
}

// A listener's table overrides downstream.tls key by key: here DoT caps the
// version and keeps the cipher list it inherits, and DoH inherits both.
func TestListenerTLSPolicy_InheritsKeyByKey(t *testing.T) {
	cd := testutil.SelfSignedCert(t) // ECDSA
	const suite = tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
	shared := tlspolicy.Settings{Profile: "legacy", CipherSuites: []string{tls.CipherSuiteName(suite), "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}
	cfg := tlsListenerCfg(cd, shared, &tlspolicy.Settings{MaxVersion: "1.2"}, nil)

	dot := startPolicyListener(t, "dot", cfg, nil)
	st, err := clientHandshake(cd, dot, func(c *tls.Config) { c.CipherSuites = []uint16{suite} })
	if err != nil || st.Version != tls.VersionTLS12 || st.CipherSuite != suite {
		t.Errorf("DoT: %s %s err=%v, want TLS 1.2 with the inherited suite", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), err)
	}
	// A suite left out of the inherited list is refused.
	if _, err := clientHandshake(cd, dot, func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256}
	}); err == nil {
		t.Error("DoT accepted a cipher suite downstream.tls does not list")
	}

	doh := startPolicyListener(t, "doh", tlsListenerCfg(cd, shared, &tlspolicy.Settings{MaxVersion: "1.2"}, nil), nil)
	if st, err := clientHandshake(cd, doh, defaultClient); err != nil || st.Version != tls.VersionTLS13 {
		t.Errorf("DoH: %s err=%v, want TLS 1.3 (no max_version of its own)", tls.VersionName(st.Version), err)
	}
}
