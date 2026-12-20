// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// The startup log shows each upstream's TLS settings as the proxy will use
// them, after its own tls table overrides upstream_settings.tls.
func TestLogStartupInfo_UpstreamTLS(t *testing.T) {
	cfg := config.DefaultConfig()
	off := false
	cfg.Upstream = []config.UpstreamServer{
		{Address: "https://a.example/dns-query", Protocol: "doh"},
		{Address: "b.example:853", Protocol: "dot", TLS: &config.ClientTLS{
			Settings: tlspolicy.Settings{Profile: "PQC"}, VerifyCertificates: &off, CertSHA256: []string{"00", "11"}}},
		{Address: "9.9.9.9:53", Protocol: "udp"},
	}
	var buf bytes.Buffer
	logStartupInfo(cfg, logging.NewWriterLogger(&buf, logging.Config{StdoutMode: "info", Synchronous: true}, "test"))
	out := buf.String()
	for _, want := range []string{
		"[0] https://a.example/dns-query (doh, tls=modern, verify_cert=true, block_signals=",
		"[1] b.example:853 (dot, tls=pqc, verify_cert=false, cert_sha256=2, block_signals=",
		"[2] 9.9.9.9:53 (udp, block_signals=",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
}

// When the config has errors, its warnings are printed before them: a
// deprecated or unknown setting often explains the error.
func TestReportConfigErrors(t *testing.T) {
	var buf bytes.Buffer
	if reportConfigErrors(&buf, []string{"Deprecated setting: tls"}, nil) || buf.Len() != 0 {
		t.Errorf("no errors: printed %q", buf.String())
	}
	if !reportConfigErrors(&buf, []string{"Deprecated setting: tls"}, []string{"DoT listener needs a certificate"}) {
		t.Fatal("errors not reported")
	}
	if want := "WARN  | Deprecated setting: tls\nERROR | DoT listener needs a certificate\n"; buf.String() != want {
		t.Errorf("printed %q, want %q", buf.String(), want)
	}
}

// The speed test runs the same config checks as startup, so it never queries
// an upstream the server would refuse to use (for example http:// with
// certificate verification on). Warnings are shown either way: the speed test
// is interactive and has no log file to read them from.
func TestCheckSpeedConfig(t *testing.T) {
	httpUpstream := func(verify bool) *config.Config {
		cfg := config.DefaultConfig()
		cfg.Upstream = []config.UpstreamServer{{
			Address:  "http://dns.example/dns-query",
			Protocol: "doh",
			TLS:      &config.ClientTLS{VerifyCertificates: &verify},
		}}
		return cfg
	}
	valid := config.DefaultConfig()
	valid.Upstream = []config.UpstreamServer{{Address: "https://dns.example/dns-query", Protocol: "doh"}}
	tests := []struct {
		name   string
		cfg    *config.Config
		wantOK bool
		want   string
	}{
		{"valid config", valid, true, ""},
		{"no upstream", config.DefaultConfig(), false,
			"ERROR | no upstream DNS servers configured; add at least one [[upstream]] entry\n"},
		{"error stops the test", httpUpstream(true), false,
			"ERROR | upstream[0] http://dns.example/dns-query: http:// needs verify_certificates = false\n"},
		{"warning is shown", httpUpstream(false), true,
			"WARN  | upstream[0] http://dns.example/dns-query: plain HTTP, not encrypted\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			if ok := checkSpeedConfig(&buf, tt.cfg); ok != tt.wantOK {
				t.Errorf("checkSpeedConfig = %v, want %v", ok, tt.wantOK)
			}
			if buf.String() != tt.want {
				t.Errorf("printed %q, want %q", buf.String(), tt.want)
			}
		})
	}
}
