// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

func loadConfigString(t *testing.T, content string) (*Config, error) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, _, err := Load(cfgPath)
	return cfg, err
}

func hasWarning(warns []string, fragments ...string) bool {
	for _, w := range warns {
		ok := true
		for _, f := range fragments {
			if !strings.Contains(w, f) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Each upstream keeps its own list; one without the key uses the default.
func TestLoad_BlockSignals_PerUpstream(t *testing.T) {
	cfg, err := loadConfigString(t, `
[[upstream]]
address = "https://a.example/dns-query"
protocol = "doh"
block_signals = ["refused", "nxdomain"]

[[upstream]]
address = "b.example:853"
protocol = "dot"
block_signals = ["ede:18"]

[[upstream]]
address = "192.0.2.53:53"
protocol = "udp"
block_signals = ["null_ip", "ip:::", "ip:0.0.0.0", "ip:127.0.0.1", "ip:146.112.61.104/29", "ip:2001:db8::/32", "cname:block.example", "servfail+ede:18"]

[[upstream]]
address = "https://d.example/dns-query"
protocol = "doh"

[[upstream]]
address = "https://e.example/dns-query"
protocol = "doh"
block_signals = []

[[upstream]]
address = "https://f.example/dns-query"
protocol = "doh"
block_signals = ["none"]
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Upstream) != 6 {
		t.Fatalf("got %d upstreams, want 6", len(cfg.Upstream))
	}

	want := [][]string{
		{"refused", "nxdomain"},
		{"ede:18"},
		{"null_ip", "ip:::", "ip:0.0.0.0", "ip:127.0.0.1", "ip:146.112.61.104/29", "ip:2001:db8::/32", "cname:block.example", "servfail+ede:18"},
		dnsmsg.DefaultBlockSignalNames,
		dnsmsg.DefaultBlockSignalNames,
		{"none"},
	}
	for i, u := range cfg.Upstream {
		sig, err := u.ParseBlockSignals()
		if err != nil {
			t.Errorf("upstream[%d]: %v", i, err)
			continue
		}
		if !slices.Equal(sig.Names(), want[i]) {
			t.Errorf("upstream[%d] signals=%v, want %v", i, sig.Names(), want[i])
		}
	}
	if cfg.Upstream[3].BlockSignals != nil {
		t.Errorf("absent key: BlockSignals=%v, want nil", cfg.Upstream[3].BlockSignals)
	}

	_, errs := cfg.Validate()
	for _, e := range errs {
		if strings.Contains(e, "block_signals") {
			t.Errorf("unexpected block_signals error: %s", e)
		}
	}
}

func TestLoad_BlockSignals_WrongTOMLType(t *testing.T) {
	_, err := loadConfigString(t, `
[[upstream]]
address = "https://a.example/dns-query"
protocol = "doh"
block_signals = "refused"
`)
	if err == nil {
		t.Fatal("a string instead of an array must fail to load")
	}
}

func TestValidate_BlockSignals_Errors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Upstream = []UpstreamServer{
		{Address: "https://ok.example/dns-query", Protocol: "doh", BlockSignals: []string{"refused"}},
		{Address: "https://bad.example/dns-query", Protocol: "doh", BlockSignals: []string{"refused", "blocked", "ip:999.1.1.1", "refused+nxdomain"}},
		{Address: "https://none.example/dns-query", Protocol: "doh", BlockSignals: []string{"none", "refused"}},
	}
	_, errs := cfg.Validate()

	for _, want := range []string{
		`upstream[1] https://bad.example/dns-query: block_signals[1] "blocked": unknown signal`,
		`upstream[1] https://bad.example/dns-query: block_signals[2] "ip:999.1.1.1": invalid ip address`,
		`upstream[1] https://bad.example/dns-query: block_signals[3] "refused+nxdomain"`,
		`upstream[2] https://none.example/dns-query: block_signals: "none" must be the only entry`,
	} {
		if !hasError(errs, want) {
			t.Errorf("missing error %q in %v", want, errs)
		}
	}
	for _, e := range errs {
		if strings.Contains(e, "upstream[0]") {
			t.Errorf("valid upstream reported an error: %s", e)
		}
		if strings.Contains(e, "\n") {
			t.Errorf("error spans lines: %q", e)
		}
	}
}

func TestValidate_BlockSignals_Warnings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Upstream = []UpstreamServer{
		{Address: "https://a.example/dns-query", Protocol: "doh", BlockSignals: []string{"nodata"}},
		{Address: "https://b.example/dns-query", Protocol: "doh", BlockSignals: []string{"servfail", "nxdomain"}},
		{Address: "https://c.example/dns-query", Protocol: "doh", BlockSignals: []string{"servfail+ede:18", "nxdomain+ede:17"}},
	}
	warns, errs := cfg.Validate()
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	for _, frag := range [][]string{
		{"upstream[0]", `"nodata"`},
		{"upstream[1]", `"servfail"`},
		{"upstream[1]", `"nxdomain"`},
	} {
		if !hasWarning(warns, frag...) {
			t.Errorf("missing warning %v in %v", frag, warns)
		}
	}
	if hasWarning(warns, "upstream[2]") {
		t.Errorf("narrowed signals must not warn: %v", warns)
	}
}

func TestValidate_DefaultConfig_NoBlockSignalFindings(t *testing.T) {
	warns, errs := DefaultConfig().Validate()
	for _, m := range append(warns, errs...) {
		if strings.Contains(m, "block signal") || strings.Contains(m, "block_signals") {
			t.Errorf("default config reported %q", m)
		}
	}
}

func TestUpstreamServer_ParseBlockSignals(t *testing.T) {
	u := UpstreamServer{BlockSignals: []string{"Servfail + EDE:18"}}
	sig, err := u.ParseBlockSignals()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sig.Names(), []string{"servfail+ede:18"}) {
		t.Errorf("Names()=%v", sig.Names())
	}
	if _, err := (&UpstreamServer{BlockSignals: []string{"bogus"}}).ParseBlockSignals(); err == nil {
		t.Error("want an error for an unknown signal")
	}
}

// Every block_signals example in the generated config file and in
// docs/configuration.md must be valid, so the documentation cannot drift from
// the parser.
func TestBlockSignalExamplesParse(t *testing.T) {
	for name, content := range map[string]string{
		"generated config": DefaultConfigContent(), "docs/configuration.md": configurationDoc(t),
	} {
		found := 0
		for _, line := range strings.Split(content, "\n") {
			if !strings.HasPrefix(line, "block_signals =") {
				continue
			}
			found++
			var v struct {
				BlockSignals []string `toml:"block_signals"`
			}
			if _, err := toml.Decode(line, &v); err != nil {
				t.Errorf("%s: %q is not valid TOML: %v", name, line, err)
				continue
			}
			if _, err := dnsmsg.ParseBlockSignals(v.BlockSignals); err != nil {
				t.Errorf("%s: %q: %v", name, line, err)
			}
		}
		if found < 2 {
			t.Errorf("%s: found %d block_signals lines, want at least 2", name, found)
		}
	}
}

// The generated config file still loads and validates.
func TestDefaultConfigContent_LoadsWithBlockSignalDocs(t *testing.T) {
	cfg, err := loadConfigString(t, DefaultConfigContent())
	if err != nil {
		t.Fatalf("load generated config: %v", err)
	}
	if _, errs := cfg.Validate(); len(errs) != 0 {
		t.Errorf("generated config has errors: %v", errs)
	}
}

// The generated config sets Quad9 and Cloudflare Security, each as one
// upstream with a DoH and a DoT server, the default strategy, post-quantum TLS
// and explicit block_signals rather than relying on "default".
func TestDefaultConfigContent_Upstreams(t *testing.T) {
	gen, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatalf("load generated config: %v", err)
	}
	want := []struct{ name, doh, dot string }{
		{"Quad9", "https://dns.quad9.net/dns-query", "dns.quad9.net:853"},
		{"Cloudflare Security", "https://security.cloudflare-dns.com/dns-query", "security.cloudflare-dns.com:853"},
	}
	if len(gen.Upstream) != len(want) {
		t.Fatalf("generated config has %d upstreams, want %d", len(gen.Upstream), len(want))
	}
	for i, w := range want {
		u := gen.Upstream[i]
		if u.Name != w.name || u.StrategyName() != DefaultStrategy {
			t.Errorf("upstream %d: name %q strategy %q, want %q %q", i, u.Name, u.StrategyName(), w.name, DefaultStrategy)
		}
		if s := u.Servers; len(s) != 2 || s[0].Address != w.doh || s[0].Protocol != "doh" || s[1].Address != w.dot || s[1].Protocol != "dot" {
			t.Errorf("%s: servers %+v, want %s then %s", w.name, s, w.doh, w.dot)
		}
		for _, e := range u.Endpoints() {
			if tls := gen.UpstreamTLS(e); tls.Profile != "pqc" || !tls.Verify() {
				t.Errorf("%s %s: tls %+v, want pqc with verification", w.name, e.Address, tls)
			}
		}
		if len(u.BlockSignals) == 0 || slices.Contains(u.BlockSignals, "default") {
			t.Errorf("%s has no explicit block_signals: %v", w.name, u.BlockSignals)
		}
		if _, err := u.ParseBlockSignals(); err != nil {
			t.Errorf("%s: %v", w.name, err)
		}
	}
}

func TestLoad_UpstreamName(t *testing.T) {
	cfg, err := loadConfigString(t, `
[[upstream]]
address = "abc123.dns.nextdns.io:853"
protocol = "dot"
name = "NextDNS"

[[upstream]]
address = "https://dns.quad9.net/dns-query"
protocol = "doh"
`)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Upstream[0].Name != "NextDNS" || cfg.Upstream[1].Name != "" {
		t.Errorf("names=%q, %q", cfg.Upstream[0].Name, cfg.Upstream[1].Name)
	}
	if _, errs := cfg.Validate(); hasError(errs, "name") {
		t.Errorf("unexpected name error: %v", errs)
	}
}

func TestValidate_UpstreamName(t *testing.T) {
	tests := []struct {
		name    string
		wantErr string // "" for valid
	}{
		{"", ""},
		{"NextDNS", ""},
		{"Home filter (DoT)", ""},
		{"Filtre \u00e9cole", ""}, // UTF-8 is allowed in EDE text
		{strings.Repeat("n", maxUpstreamNameLen), ""},
		{"   ", "name is blank; remove it to use the address"},
		{strings.Repeat("n", maxUpstreamNameLen+1), "must be at most 64"},
		{"Next\nDNS", "without control characters"},
		{"Next\x00DNS", "without control characters"},
		{"bad\xffutf8", "valid UTF-8"},
	}
	for _, tt := range tests {
		cfg := DefaultConfig()
		cfg.Upstream = []UpstreamServer{{Address: "https://a.example/dns-query", Protocol: "doh", Name: tt.name}}
		_, errs := cfg.Validate()
		var nameErrs []string
		for _, e := range errs {
			if strings.Contains(e, ": name") {
				nameErrs = append(nameErrs, e)
			}
		}
		if tt.wantErr == "" {
			if len(nameErrs) != 0 {
				t.Errorf("name %q: unexpected errors %v", tt.name, nameErrs)
			}
			continue
		}
		if len(nameErrs) != 1 || !strings.Contains(nameErrs[0], tt.wantErr) || !strings.Contains(nameErrs[0], "upstream[0]") {
			t.Errorf("name %q: errors %v, want one containing %q", tt.name, nameErrs, tt.wantErr)
		}
	}
}
