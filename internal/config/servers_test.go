// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// loadTOML writes body as a config file and loads it.
func loadTOML(t *testing.T, body string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func hasMsg(msgs []string, sub string) bool {
	for _, m := range msgs {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

// The servers list parses in both TOML forms the docs show: one line per
// server, and a server spread over several lines (TOML 1.1).
func TestServers_Parse(t *testing.T) {
	cfg := loadTOML(t, `
[[upstream]]
name = "Cloudflare"
strategy = "round_robin"
block_signals = ["null_ip"]
tls = { profile = "pqc" }
servers = [
  { address = "https://security.cloudflare-dns.com/dns-query", protocol = "doh" },
  # a comment between servers
  {
    address = "security.cloudflare-dns.com:853",
    protocol = "dot",
    tls = { profile = "legacy" },
  },
  { address = "1.1.1.2:53", protocol = "udp" },
]

[[upstream]]
address = "https://dns.quad9.net/dns-query"
protocol = "doh"
`)
	if len(cfg.Upstream) != 2 {
		t.Fatalf("%d upstreams", len(cfg.Upstream))
	}
	warns, errs := cfg.Validate()
	if len(errs) > 0 {
		t.Fatalf("errors: %v", errs)
	}
	if hasMsg(warns, "Unknown setting") {
		t.Errorf("unexpected unknown-key warning: %v", warns)
	}
	u := &cfg.Upstream[0]
	if u.StrategyName() != StrategyRoundRobin {
		t.Errorf("strategy %q", u.StrategyName())
	}
	eps := u.Endpoints()
	if len(eps) != 3 {
		t.Fatalf("%d endpoints", len(eps))
	}
	for _, e := range eps {
		if e.Name != "Cloudflare" || len(e.BlockSignals) != 1 || e.Servers != nil || e.Strategy != "" {
			t.Errorf("endpoint %s must carry the upstream's name and signals only: %+v", e.Address, e)
		}
	}
	if eps[0].TLS == nil || eps[0].TLS.Profile != "pqc" {
		t.Errorf("server 0 inherits the upstream's tls: %+v", eps[0].TLS)
	}
	if eps[1].TLS == nil || eps[1].TLS.Profile != "legacy" {
		t.Errorf("server 1's own tls overrides: %+v", eps[1].TLS)
	}
	if eps[2].TLS != nil {
		t.Error("a udp server takes no tls from the upstream")
	}
	if got := cfg.UpstreamTLS(eps[0]).Profile; got != "pqc" {
		t.Errorf("effective profile of server 0: %q", got)
	}

	single := cfg.Upstream[1].Endpoints()
	if len(single) != 1 || single[0].Address != "https://dns.quad9.net/dns-query" || cfg.Upstream[1].StrategyName() != StrategyFailover {
		t.Errorf("a single-server upstream is its own endpoint: %+v", single)
	}
}

// A server's tls is laid over the upstream's key by key.
func TestServers_TLSInheritsKeyByKey(t *testing.T) {
	off := false
	u := UpstreamServer{
		TLS: &ClientTLS{Settings: tlspolicy.Settings{Profile: "pqc"}, CertSHA256: []string{"AA"}},
		Servers: []UpstreamEndpoint{
			{Address: "a:853", Protocol: "dot", TLS: &ClientTLS{VerifyCertificates: &off}},
		},
	}
	e := u.Endpoints()[0]
	if e.TLS.Profile != "pqc" || len(e.TLS.CertSHA256) != 1 || e.TLS.VerifyCertificates == nil || *e.TLS.VerifyCertificates {
		t.Errorf("merged tls %+v", e.TLS)
	}
	if u.TLS.VerifyCertificates != nil {
		t.Error("merging must not change the upstream's own table")
	}
}

func TestServers_Validate(t *testing.T) {
	ok := []UpstreamEndpoint{{Address: "a.example:853", Protocol: "dot"}, {Address: "https://a.example/dns-query", Protocol: "doh"}}
	cases := []struct {
		name    string
		u       UpstreamServer
		wantErr string
		wantW   string
	}{
		{"address and servers", UpstreamServer{Address: "x:53", Protocol: "udp", Servers: ok}, "address and protocol go in each entry of servers", ""},
		{"empty server address", UpstreamServer{Servers: []UpstreamEndpoint{{Protocol: "dot"}}}, "upstream[0] servers[0]: address is empty", ""},
		{"bad server protocol", UpstreamServer{Servers: []UpstreamEndpoint{{Address: "a:853", Protocol: "quic"}}}, `servers[0] a:853: unsupported protocol "quic"`, ""},
		{"bad strategy", UpstreamServer{Strategy: "fastest_ever", Servers: ok}, `unsupported strategy "fastest_ever"`, ""},
		{"strategy on one server", UpstreamServer{Address: "a:853", Protocol: "dot", Strategy: "random"}, "", "strategy has no effect with a single server"},
		{"duplicate server", UpstreamServer{Servers: []UpstreamEndpoint{ok[0], {Address: "A.EXAMPLE:853", Protocol: "dot"}}}, "", "listed twice"},
		{"udp server with tls", UpstreamServer{Servers: []UpstreamEndpoint{{Address: "a:53", Protocol: "udp", TLS: &ClientTLS{}}}}, "tls cannot be set on a udp upstream", ""},
		{"bad signals on upstream", UpstreamServer{Name: "P", BlockSignals: []string{"bogus"}, Servers: ok}, "upstream[0] P", ""},
	}
	for _, tc := range cases {
		cfg := DefaultConfig()
		cfg.Upstream = []UpstreamServer{tc.u}
		warns, errs := cfg.Validate()
		if tc.wantErr != "" && !hasMsg(errs, tc.wantErr) {
			t.Errorf("%s: want error %q, got %v", tc.name, tc.wantErr, errs)
		}
		if tc.wantErr == "" && len(errs) > 0 {
			t.Errorf("%s: unexpected errors %v", tc.name, errs)
		}
		if tc.wantW != "" && !hasMsg(warns, tc.wantW) {
			t.Errorf("%s: want warning %q, got %v", tc.name, tc.wantW, warns)
		}
	}

	// DoH paths may carry a case-sensitive account ID: only the scheme and
	// host compare case-insensitively.
	for _, tc := range []struct {
		a, b string
		dup  bool
	}{
		{"https://dns.example/AbC", "https://dns.example/abc", false},
		{"https://dns.example/AbC", "HTTPS://DNS.Example/AbC", true},
	} {
		cfg := DefaultConfig()
		cfg.Upstream = []UpstreamServer{{Servers: []UpstreamEndpoint{{Address: tc.a, Protocol: "doh"}, {Address: tc.b, Protocol: "doh"}}}}
		warns, _ := cfg.Validate()
		if got := hasMsg(warns, "listed twice"); got != tc.dup {
			t.Errorf("%s and %s: listed twice=%v, want %v", tc.a, tc.b, got, tc.dup)
		}
	}

	cfg := DefaultConfig()
	many := make([]UpstreamEndpoint, maxUpstreamServers+1)
	for i := range many {
		many[i] = UpstreamEndpoint{Address: "10.0.0." + string(rune('a'+i)) + ":53", Protocol: "udp"}
	}
	cfg.Upstream = []UpstreamServer{{Servers: many}}
	if _, errs := cfg.Validate(); !hasMsg(errs, "at most 16") {
		t.Errorf("too many servers: %v", errs)
	}

	cfg = DefaultConfig()
	cfg.Upstream = []UpstreamServer{{Name: "P", Strategy: StrategyFastest, Servers: ok}}
	if _, errs := cfg.Validate(); len(errs) > 0 {
		t.Errorf("valid upstream rejected: %v", errs)
	}
}

// The commented example in the generated config is valid once uncommented.
func TestServers_TemplateExampleIsValid(t *testing.T) {
	tmpl := DefaultConfigContent()
	start := strings.Index(tmpl, "# [[upstream]]\n# name = \"Cloudflare\"")
	if start < 0 {
		t.Fatal("servers example not found in the template")
	}
	end := strings.Index(tmpl[start:], "# ]\n")
	if end < 0 {
		t.Fatal("end of the servers example not found")
	}
	var b strings.Builder
	for _, line := range strings.Split(tmpl[start:start+end+len("# ]")], "\n") {
		b.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "#"), " "))
		b.WriteByte('\n')
	}
	cfg := loadTOML(t, b.String())
	if len(cfg.Upstream) != 1 || len(cfg.Upstream[0].Servers) != 2 {
		t.Fatalf("example parsed to %+v", cfg.Upstream)
	}
	if _, errs := cfg.Validate(); len(errs) > 0 {
		t.Errorf("example invalid: %v", errs)
	}
}

// A file's [[upstream]] list replaces the default upstreams: an upstream
// that leaves a key out does not get a default upstream's value for it.
func TestLoad_UpstreamsReplaceDefaults(t *testing.T) {
	cfg := loadTOML(t, `
[[upstream]]
address = "9.9.9.9:53"
protocol = "udp"

[[upstream]]
name = "P"
servers = [{ address = "a.example:853", protocol = "dot" }]
`)
	if len(cfg.Upstream) != 2 {
		t.Fatalf("%d upstreams", len(cfg.Upstream))
	}
	if cfg.Upstream[0].BlockSignals != nil {
		t.Errorf("omitted block_signals must stay unset (the documented default), got %v", cfg.Upstream[0].BlockSignals)
	}
	if u := cfg.Upstream[1]; u.Address != "" || u.Protocol != "" || u.BlockSignals != nil {
		t.Errorf("default upstream values leaked: %+v", u)
	}
	if _, errs := cfg.Validate(); len(errs) > 0 {
		t.Errorf("errors: %v", errs)
	}

	// No [[upstream]] in the file: the defaults stay.
	cfg = loadTOML(t, "[cache]\nenabled = true\n")
	if len(cfg.Upstream) != len(DefaultConfig().Upstream) {
		t.Errorf("a file without upstreams keeps the defaults, got %d", len(cfg.Upstream))
	}
}

// name, block_signals and strategy belong to the upstream: set on one
// server they are unknown settings, reported as such.
func TestServers_UpstreamKeysOnAServer(t *testing.T) {
	cfg := loadTOML(t, `
[[upstream]]
servers = [
  { address = "a.example:853", protocol = "dot", block_signals = ["nxdomain"], name = "A" },
]
`)
	warns, errs := cfg.Validate()
	if len(errs) > 0 {
		t.Fatalf("errors: %v", errs)
	}
	for _, k := range []string{"upstream.servers.block_signals", "upstream.servers.name"} {
		if !hasMsg(warns, "Unknown setting: "+k) {
			t.Errorf("want an unknown-setting warning for %s, got %v", k, warns)
		}
	}
}

// The TOML decoder lays a file's array of tables over a default slice of
// structs element by element, keeping every key the file leaves out (see
// Load). Upstream is the only such default, and Load resets it; a new one
// would need the same treatment.
func TestDefaultConfig_NoOtherDefaultTableArrays(t *testing.T) {
	var walk func(path string, v reflect.Value)
	walk = func(path string, v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				walk(path, v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				if f := v.Type().Field(i); f.IsExported() {
					walk(path+"."+f.Name, v.Field(i))
				}
			}
		case reflect.Slice, reflect.Map:
			elem := v.Type().Elem()
			if elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			if v.Len() > 0 && elem.Kind() == reflect.Struct && path != ".Upstream" {
				t.Errorf("DefaultConfig()%s is a non-empty default of tables; reset it in Load like Upstream", path)
			}
		}
	}
	walk("", reflect.ValueOf(DefaultConfig()))
}
