// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/server"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// startSelfSignedDoT is a DoT upstream with a self-signed certificate that
// answers every A query with 192.0.2.1. It returns its address and the
// certificate's SHA-256 in the form openssl prints.
func startSelfSignedDoT(t *testing.T) (string, string) {
	t.Helper()
	cd := testutil.SelfSignedCert(t)
	addr := testutil.StartDoTServer(t, &tls.Config{Certificates: []tls.Certificate{cd.TLS}}, func(q *dns.Msg) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.Header{Name: q.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
			A:   rdata.A{Addr: netip.MustParseAddr("192.0.2.1")},
		})
		return resp
	}, nil)
	// Formatted here rather than with tlspolicy.Fingerprint, so the test
	// checks that ParseFingerprint reads what openssl prints.
	sum := sha256.Sum256(cd.TLS.Leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return addr, strings.Join(parts, ":")
}

// serveConfigFile loads a config file the way dnsieve does, starts the
// proxy's plain listener with it and returns the port.
func serveConfigFile(t *testing.T, content string) (int, []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	warns, errs := cfg.Validate()
	if len(errs) != 0 {
		t.Fatalf("config errors: %v", errs)
	}
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "integration")
	resolver, err := upstream.NewResolver(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resolver.Close)
	c := cache.New(cfg.Cache.MaxEntries, cfg.Cache.BlockedTTL, cfg.Cache.MinTTL, cfg.Cache.RenewPercent)
	handler := server.NewHandler(resolver, nil, nil, c, logger, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = server.ServePlain(ctx, handler, cfg, logger) }()
	waitForServer(t, cfg.Downstream.Plain.Port)
	return cfg.Downstream.Plain.Port, warns
}

func pinnedConfig(port int, addr, tlsLine string) string {
	return fmt.Sprintf(`
[[upstream]]
address = %q
protocol = "dot"
%s

[upstream_settings]
timeout_ms = 2000
min_wait_ms = 0
bootstrap_dns = ""

[downstream.plain]
enabled = true
listen_addresses = ["127.0.0.1"]
port = %d

[cache]
enabled = false
`, addr, tlsLine, port)
}

// The proxy reaches an upstream with a self-signed certificate through
// cert_sha256 and refuses it when the certificate does not match.
func TestIntegration_PinnedSelfSignedUpstream(t *testing.T) {
	addr, pin := startSelfSignedDoT(t)
	tests := []struct {
		name    string
		tlsLine string
		rcode   uint16
	}{
		{"pinned", fmt.Sprintf("tls = { verify_certificates = false, cert_sha256 = [%q] }", pin), dns.RcodeSuccess},
		{"pinned, lower case without colons", fmt.Sprintf("tls = { verify_certificates = false, cert_sha256 = [%q] }",
			strings.ToLower(strings.ReplaceAll(pin, ":", ""))), dns.RcodeSuccess},
		{"wrong pin", fmt.Sprintf("tls = { verify_certificates = false, cert_sha256 = [%q] }", strings.Repeat("00:", 31)+"00"), dns.RcodeServerFailure},
		{"verified, no pin", "", dns.RcodeServerFailure},
		{"verified and pinned", fmt.Sprintf("tls = { cert_sha256 = [%q] }", pin), dns.RcodeServerFailure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, warns := serveConfigFile(t, pinnedConfig(findFreePort(t), addr, tt.tlsLine))
			for _, w := range warns {
				if strings.Contains(w, "certificate verification is off") {
					t.Errorf("warning %q for a pinned or verified upstream", w)
				}
			}
			resp := queryLocal(t, port, "example.com", dns.TypeA)
			if resp.Rcode != tt.rcode {
				t.Fatalf("rcode %s, want %s", dns.RcodeToString[resp.Rcode], dns.RcodeToString[tt.rcode])
			}
			if tt.rcode == dns.RcodeSuccess {
				if len(resp.Answer) != 1 || !strings.Contains(resp.Answer[0].String(), "192.0.2.1") {
					t.Errorf("answer %v, want the upstream's 192.0.2.1", resp.Answer)
				}
			}
		})
	}
}

// Without a pin, turning verification off is reported at startup.
func TestIntegration_UnpinnedUnverifiedWarns(t *testing.T) {
	addr, _ := startSelfSignedDoT(t)
	port, warns := serveConfigFile(t, pinnedConfig(findFreePort(t), addr, "tls = { verify_certificates = false }"))
	found := false
	for _, w := range warns {
		found = found || strings.Contains(w, addr+": certificate verification is off")
	}
	if !found {
		t.Errorf("warnings %v, want verification reported off", warns)
	}
	if resp := queryLocal(t, port, "example.com", dns.TypeA); resp.Rcode != dns.RcodeSuccess {
		t.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
	}
}
