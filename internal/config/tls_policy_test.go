// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package config

import (
	"crypto/sha256"
	"crypto/tls"
	"strings"
	"testing"

	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// testPin is a well-formed cert_sha256 value and the bytes it stands for.
const testPin = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"

var testPinBytes = [sha256.Size]byte{
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
}

// tlsCfg is a config with one DoH upstream and the given extra TOML.
func tlsCfg(t *testing.T, extra string) *Config {
	t.Helper()
	cfg, err := loadConfigString(t, `
[[upstream]]
address = "https://a.example/dns-query"
protocol = "doh"
`+extra)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return cfg
}

func TestTLSPolicy_Defaults(t *testing.T) {
	cfg := DefaultConfig()
	// Upstreams default to TLS 1.3 only; listeners also accept TLS 1.2
	// clients (RFC 9325 s3.1.1: implementations MUST support TLS 1.2).
	for name, s := range map[string]tlspolicy.Settings{
		"upstream": cfg.UpstreamSettings.TLS.Settings, "whitelist": cfg.WhitelistTLS().Settings,
	} {
		if s.Profile != "modern" {
			t.Errorf("%s profile=%q, want modern", name, s.Profile)
		}
	}
	for name, s := range map[string]tlspolicy.Settings{
		"listeners": cfg.Downstream.TLS.Settings, "dot": cfg.DoTTLS(), "doh": cfg.DoHTLS(),
	} {
		if s.Profile != "legacy" {
			t.Errorf("%s profile=%q, want legacy", name, s.Profile)
		}
	}
	if !cfg.UpstreamSettings.TLS.Verify() || !cfg.WhitelistTLS().Verify() || len(cfg.UpstreamSettings.TLS.CertSHA256) != 0 {
		t.Errorf("default upstream tls %+v, want verification on and no pins", cfg.UpstreamSettings.TLS)
	}
	gen, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if gen.UpstreamSettings.TLS.Profile != "modern" || gen.Downstream.TLS.Profile != "legacy" || !gen.UpstreamSettings.TLS.Verify() {
		t.Errorf("generated config: upstream %+v, listeners %q", gen.UpstreamSettings.TLS, gen.Downstream.TLS.Profile)
	}
	warns, errs := gen.Validate()
	for _, m := range append(warns, errs...) {
		if strings.Contains(m, "tls") || strings.Contains(m, "TLS profile") || strings.Contains(m, "certificate") {
			t.Errorf("generated config reports %q", m)
		}
	}
}

// A config file without any tls key keeps the defaults: TLS 1.3 to
// upstreams, TLS 1.2 and 1.3 from clients, certificate verification on.
func TestTLSPolicy_OmittedKeysUseTheDefault(t *testing.T) {
	cfg := tlsCfg(t, "")
	for _, s := range []tlspolicy.Settings{cfg.UpstreamTLS(cfg.Upstream[0]).Settings, cfg.WhitelistTLS().Settings} {
		p, _, err := tlspolicy.Compile(s)
		if err != nil || p.Profile != "modern" || p.MinVersion != tls.VersionTLS13 {
			t.Errorf("upstream Compile(%+v)=%v, %v", s, p, err)
		}
	}
	for _, s := range []tlspolicy.Settings{cfg.DoTTLS(), cfg.DoHTLS()} {
		p, _, err := tlspolicy.Compile(s)
		if err != nil || p.Profile != "legacy" || p.MinVersion != tls.VersionTLS12 || p.MaxVersion != tls.VersionTLS13 {
			t.Errorf("listener Compile(%+v)=%v, %v", s, p, err)
		}
	}
	if !cfg.UpstreamTLS(cfg.Upstream[0]).Verify() || !cfg.WhitelistTLS().Verify() {
		t.Error("verification is off without any setting")
	}
}

func TestTLSPolicy_Decoding(t *testing.T) {
	cfg, err := loadConfigString(t, `
[[upstream]]
address = "https://a.example/dns-query"
protocol = "doh"
tls = { profile = "pqc" }

[[upstream]]
address = "b.example:853"
protocol = "dot"

[[upstream]]
address = "https://192.168.1.10/dns-query"
protocol = "doh"
tls = { verify_certificates = false, cert_sha256 = ["`+testPin+`"] }

[upstream_settings.tls]
profile = "legacy"
min_version = "1.2"
key_exchange = ["X25519", "P-256"]
cipher_suites = ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
verify_certificates = true

[downstream.tls]
cert_file = "/etc/dnsieve/cert.pem"
key_file = "/etc/dnsieve/key.pem"
profile = "legacy"

[downstream.dot.tls]
profile = "all"

[downstream.doh.tls]
profile = "pqc"

[whitelist.tls]
profile = "modern"
`)
	if err != nil {
		t.Fatal(err)
	}
	// Keys an upstream's table sets win; the rest come from the global one.
	if got := cfg.UpstreamTLS(cfg.Upstream[0]); got.Profile != "pqc" || got.MinVersion != "1.2" || len(got.KeyExchange) != 2 || !got.Verify() {
		t.Errorf("upstream[0] = %+v, want pqc over the global table", got)
	}
	if got := cfg.UpstreamTLS(cfg.Upstream[1]); got.Profile != "legacy" || got.MinVersion != "1.2" || len(got.KeyExchange) != 2 || len(got.CipherSuites) != 1 {
		t.Errorf("upstream[1] = %+v, want the global table", got)
	}
	got := cfg.UpstreamTLS(cfg.Upstream[2])
	if got.Profile != "legacy" || got.Verify() || len(got.CertSHA256) != 1 {
		t.Errorf("upstream[2] = %+v, want legacy, verification off, one pin", got)
	}
	if pins, err := got.Pins(); err != nil || len(pins) != 1 || pins[0] != testPinBytes {
		t.Errorf("pins %x, %v", pins, err)
	}
	if lt := cfg.Downstream.TLS; lt.CertFile != "/etc/dnsieve/cert.pem" || lt.KeyFile != "/etc/dnsieve/key.pem" || !lt.HasCert() || lt.Profile != "legacy" {
		t.Errorf("downstream.tls = %+v", lt)
	}
	if cfg.DoTTLS().Profile != "all" || cfg.DoHTLS().Profile != "pqc" || cfg.WhitelistTLS().Profile != "modern" {
		t.Errorf("dot=%q doh=%q whitelist=%q", cfg.DoTTLS().Profile, cfg.DoHTLS().Profile, cfg.WhitelistTLS().Profile)
	}
	if len(cfg.unknown) != 0 || len(cfg.deprecated) != 0 {
		t.Errorf("unknown %v, deprecated %v", cfg.unknown, cfg.deprecated)
	}
}

// Every more specific table overrides the general one key by key.
func TestTLSPolicy_InheritsKeyByKey(t *testing.T) {
	cfg := tlsCfg(t, `
[[upstream]]
address = "b.example:853"
protocol = "dot"
tls = { profile = "pqc" }

[[upstream]]
address = "c.example:853"
protocol = "dot"
tls = { verify_certificates = true }

[upstream_settings.tls]
profile = "legacy"
verify_certificates = false

[downstream.tls]
profile = "legacy"
key_exchange = ["X25519"]

[downstream.dot.tls]
profile = "modern"

[whitelist.tls]
cert_sha256 = ["`+testPin+`"]
`)
	if u := cfg.UpstreamTLS(cfg.Upstream[0]); u.Profile != "legacy" || u.Verify() {
		t.Errorf("upstream[0] without a table = %+v, want the global one", u)
	}
	if u := cfg.UpstreamTLS(cfg.Upstream[1]); u.Profile != "pqc" || u.Verify() {
		t.Errorf("upstream[1] = %+v, want pqc with verification off inherited", u)
	}
	if u := cfg.UpstreamTLS(cfg.Upstream[2]); u.Profile != "legacy" || !u.Verify() {
		t.Errorf("upstream[2] = %+v, want legacy with verification back on", u)
	}
	if w := cfg.WhitelistTLS(); w.Profile != "legacy" || w.Verify() || len(w.CertSHA256) != 1 {
		t.Errorf("whitelist = %+v", w)
	}
	if d := cfg.DoTTLS(); d.Profile != "modern" || len(d.KeyExchange) != 1 {
		t.Errorf("dot = %+v, want modern with key_exchange inherited", d)
	}
	if d := cfg.DoHTLS(); d.Profile != "legacy" || len(d.KeyExchange) != 1 {
		t.Errorf("doh = %+v, want downstream.tls", d)
	}
	// The accessors never change the tables they read.
	if cfg.Upstream[2].TLS.Profile != "" || cfg.Upstream[1].TLS.VerifyCertificates != nil || cfg.Downstream.DoT.TLS.KeyExchange != nil {
		t.Error("an accessor wrote into the config")
	}
}

func TestClientTLS_Pins(t *testing.T) {
	ct := ClientTLS{CertSHA256: []string{testPin, "nope", strings.ReplaceAll(testPin, ":", ""), "zz"}}
	pins, err := ct.Pins()
	if len(pins) != 2 || pins[0] != testPinBytes || pins[1] != testPinBytes {
		t.Errorf("pins %x", pins)
	}
	if err == nil || !strings.Contains(err.Error(), "cert_sha256[1]") || !strings.Contains(err.Error(), "cert_sha256[3]") {
		t.Errorf("err=%v, want both bad entries named", err)
	}
	if pins, err := (ClientTLS{}).Pins(); pins != nil || err != nil {
		t.Errorf("no pins: %v %v", pins, err)
	}
}

func TestTLSPolicy_ValidationErrors(t *testing.T) {
	tests := []struct {
		name  string
		extra string
		want  []string
	}{
		{"global", "[upstream_settings.tls]\nprofile = \"strict\"\n", []string{"upstream_settings.tls: profile \"strict\" is invalid"}},
		{"global bad pin", "[upstream_settings.tls]\ncert_sha256 = [\"x\"]\n",
			[]string{`upstream_settings.tls: cert_sha256[0]: "x" is not a SHA-256 fingerprint (64 hex digits, colons optional)`}},
		{"per upstream", "[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\ntls = { min_version = \"1.0\" }\n",
			[]string{`upstream[1] b.example:853: tls: min_version "1.0" needs profile = "all"`}},
		{"bad pin", "[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\ntls = { cert_sha256 = [\"" + testPin + "\", \"AB:CD\"] }\n",
			[]string{`upstream[1] b.example:853: tls: cert_sha256[1]: "AB:CD" is not a SHA-256 fingerprint`}},
		{"udp upstream", "[[upstream]]\naddress = \"9.9.9.9:53\"\nprotocol = \"udp\"\ntls = { profile = \"pqc\" }\n",
			[]string{"upstream[1] 9.9.9.9:53: tls cannot be set on a udp upstream"}},
		{"listeners", "[downstream.tls]\ncipher_suites = [\"TLS_FOO\"]\nprofile = \"legacy\"\n", []string{`downstream.tls: cipher_suites "TLS_FOO" is unknown`}},
		{"dot", "[downstream.dot.tls]\nmax_version = \"2\"\n", []string{`downstream.dot.tls: max_version "2" is invalid`}},
		{"doh", "[downstream.doh.tls]\nkey_exchange = []\n", []string{"downstream.doh.tls: key_exchange is empty"}},
		{"whitelist", "[whitelist.tls]\nprofile = \"x\"\n", []string{"whitelist.tls: profile \"x\" is invalid"}},
		{"whitelist bad pin", "[whitelist.tls]\ncert_sha256 = [\"12\"]\n", []string{`whitelist.tls: cert_sha256[0]: "12" is not a SHA-256 fingerprint`}},
		{"whitelist udp", "[whitelist]\nresolver_protocol = \"udp\"\nresolver_address = \"9.9.9.9:53\"\n[whitelist.tls]\nprofile = \"pqc\"\n",
			[]string{`whitelist.tls cannot be set with resolver_protocol = "udp"`}},
		{"doh needs an http/2 suite", "[downstream.tls]\ncert_file = \"c\"\nkey_file = \"k\"\nprofile = \"legacy\"\ncipher_suites = [\"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\"]\n[downstream.doh]\nenabled = true\n",
			[]string{"DoH listener: HTTP/2 with TLS 1.2 needs"}},
		{"listener needs downstream.tls certificate", "[downstream.dot]\nenabled = true\n",
			[]string{"DoT listener needs a certificate in [downstream.tls]: cert_file and key_file, or cert_base64 and key_base64"}},
		{"doh listener needs a certificate", "[downstream.doh]\nenabled = true\n",
			[]string{"DoH listener needs a certificate in [downstream.tls], or use_plaintext_http = true behind a reverse proxy"}},
		{"every error reported", "[downstream.tls]\nprofile = \"x\"\n[upstream_settings.tls]\nprofile = \"y\"\n", []string{`downstream.tls: profile "x"`, `upstream_settings.tls: profile "y"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := tlsCfg(t, tt.extra).Validate()
			for _, w := range tt.want {
				if !hasError(errs, w) {
					t.Errorf("errors %v, want one containing %q", errs, w)
				}
			}
		})
	}
}

func TestTLSPolicy_Warnings(t *testing.T) {
	const a = "upstream[0] https://a.example/dns-query"
	tests := []struct {
		name  string
		extra string
		want  []string
		not   []string
	}{
		{"upstream inherits all", "[upstream_settings.tls]\nprofile = \"all\"\n",
			[]string{"Insecure TLS profile: " + a}, nil},
		{"udp upstream is never insecure", "[upstream_settings.tls]\nprofile = \"all\"\nverify_certificates = false\n[[upstream]]\naddress = \"9.9.9.9:53\"\nprotocol = \"udp\"\n",
			nil, []string{"Insecure TLS profile: upstream[1]", "upstream[1] 9.9.9.9:53: certificate verification is off"}},
		{"verification off globally", "[upstream_settings.tls]\nverify_certificates = false\n[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\ntls = { verify_certificates = true }\n",
			[]string{a + ": certificate verification is off"}, []string{"upstream[1] b.example:853: certificate"}},
		{"verification off per upstream", "[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\ntls = { verify_certificates = false }\n",
			[]string{"upstream[1] b.example:853: certificate verification is off"}, []string{a + ": certificate"}},
		{"a pin is a check", "[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\ntls = { verify_certificates = false, cert_sha256 = [\"" + testPin + "\"] }\n",
			nil, []string{"certificate verification is off"}},
		{"whitelist verification off", "[whitelist]\nenabled = true\nlist_files = [\"x\"]\n[whitelist.tls]\nverify_certificates = false\n",
			[]string{"whitelist resolver: certificate verification is off"}, nil},
		{"whitelist pinned", "[whitelist]\nenabled = true\nlist_files = [\"x\"]\n[whitelist.tls]\nverify_certificates = false\ncert_sha256 = [\"" + testPin + "\"]\n",
			nil, []string{"whitelist resolver: certificate"}},
		{"whitelist disabled", "[upstream_settings.tls]\nprofile = \"all\"\nverify_certificates = false\n",
			nil, []string{"whitelist resolver"}},
		{"listener disabled", "[downstream.tls]\nprofile = \"all\"\n", nil, []string{"Insecure TLS profile: DoT", "Insecure TLS profile: DoH"}},
		{"dot listener", "[downstream.tls]\ncert_file = \"c\"\nkey_file = \"k\"\n[downstream.dot]\nenabled = true\n[downstream.dot.tls]\nprofile = \"all\"\n",
			[]string{"Insecure TLS profile: DoT listener"}, nil},
		{"doh listener", "[downstream.tls]\ncert_file = \"c\"\nkey_file = \"k\"\nprofile = \"all\"\n[downstream.doh]\nenabled = true\n",
			[]string{"Insecure TLS profile: DoH listener"}, nil},
		{"whitelist", "[whitelist]\nenabled = true\nlist_files = [\"x\"]\n[whitelist.tls]\nprofile = \"all\"\n",
			[]string{"Insecure TLS profile: whitelist resolver"}, nil},
		{"plaintext doh", "[downstream.doh]\nenabled = true\nuse_plaintext_http = true\n[downstream.doh.tls]\nprofile = \"pqc\"\n",
			[]string{"downstream.doh.tls has no effect with use_plaintext_http"}, nil},
		{"no-effect key", "[upstream_settings.tls]\ncipher_suites = [\"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"]\n",
			[]string{"upstream_settings.tls: cipher_suites has no effect"}, nil},
		{"verification keys mean nothing on a listener", "[downstream.dot.tls]\nverify_certificates = false\n",
			[]string{"Unknown setting: downstream.dot.tls.verify_certificates"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warns, errs := tlsCfg(t, tt.extra).Validate()
			for _, e := range errs {
				if strings.Contains(e, "tls") || strings.Contains(e, "TLS") {
					t.Errorf("unexpected error %q", e)
				}
			}
			for _, w := range tt.want {
				if !hasWarning(warns, w) {
					t.Errorf("warnings %v, want %q", warns, w)
				}
			}
			for _, w := range tt.not {
				if hasWarning(warns, w) {
					t.Errorf("unexpected warning %q in %v", w, warns)
				}
			}
		})
	}
}

// Settings from before the TLS tables moved are reported as deprecated and
// no longer read.
func TestTLSPolicy_OldLayoutIsDeprecated(t *testing.T) {
	cfg := tlsCfg(t, `
[[upstream]]
address = "b.example:853"
protocol = "dot"
verify_certificates = false

[upstream_settings]
verify_certificates = false

[tls]
cert_file = "/etc/dnsieve/cert.pem"
key_file = "/etc/dnsieve/key.pem"

[downstream.dot]
enabled = true
`)
	warns, errs := cfg.Validate()
	for _, k := range []string{"upstream.verify_certificates", "upstream_settings.verify_certificates", "tls"} {
		if !hasWarning(warns, "Deprecated setting: "+k) {
			t.Errorf("warnings %v, want %s reported as deprecated", warns, k)
		}
	}
	if n := len(deprecationWarnings(warns)); n != 3 {
		t.Errorf("deprecation warnings %v, want each setting once", deprecationWarnings(warns))
	}
	if u := unknownWarnings(warns); len(u) != 0 {
		t.Errorf("unknown-setting warnings %v", u)
	}
	// None of them is read: verification stays on and [tls] gives no
	// certificate.
	if !cfg.UpstreamTLS(cfg.Upstream[0]).Verify() || !cfg.UpstreamTLS(cfg.Upstream[1]).Verify() {
		t.Error("an old verify_certificates key was read")
	}
	if !hasError(errs, "DoT listener needs a certificate in [downstream.tls]") {
		t.Errorf("errors %v, want the DoT listener reported without a certificate", errs)
	}
}

// The tls examples in the generated config, once uncommented, and those in
// docs/configuration.md are valid.
func TestTLSPolicy_TemplateExamples(t *testing.T) {
	content := DefaultConfigContent()
	for _, ex := range []string{
		"# [downstream.dot.tls]\n# profile = \"modern\"",
		"# [downstream.doh.tls]\n# profile = \"pqc\"",
		"# [whitelist.tls]\n# profile = \"modern\"",
	} {
		if !strings.Contains(content, ex) {
			t.Fatalf("example %q is not in the template", ex)
		}
		content = strings.Replace(content, ex, strings.ReplaceAll(ex, "# ", ""), 1)
	}
	cfg, err := loadConfigString(t, content)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, errs := cfg.Validate(); len(errs) != 0 {
		t.Errorf("errors: %v", errs)
	}
	if cfg.DoTTLS().Profile != "modern" || cfg.DoHTLS().Profile != "pqc" || cfg.WhitelistTLS().Profile != "modern" {
		t.Errorf("examples not applied: dot=%q doh=%q whitelist=%q", cfg.DoTTLS().Profile, cfg.DoHTLS().Profile, cfg.WhitelistTLS().Profile)
	}

	// The per-upstream tls lines in docs/configuration.md load as written.
	var lines []string
	for _, l := range strings.Split(configurationDoc(t), "\n") {
		if strings.HasPrefix(l, "tls = {") {
			lines = append(lines, l)
		}
	}
	if all := strings.Join(lines, "\n"); !strings.Contains(all, `profile = "pqc"`) || !strings.Contains(all, "cert_sha256") {
		t.Fatalf("upstream tls examples %q, want a pqc and a pinned one", lines)
	}
	for _, l := range lines {
		cfg := tlsCfg(t, "[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\n"+l+"\n")
		warns, errs := cfg.Validate()
		if len(errs) != 0 || hasWarning(warns, "certificate verification is off") || len(cfg.unknown) != 0 {
			t.Errorf("%s: errors %v warnings %v unknown %v", l, errs, warns, cfg.unknown)
		}
		u := cfg.UpstreamTLS(cfg.Upstream[1])
		if strings.Contains(l, "pqc") {
			if u.Profile != "pqc" || !u.Verify() {
				t.Errorf("%s: %+v", l, u)
			}
		} else if pins, err := u.Pins(); u.Verify() || len(pins) != 1 || err != nil {
			t.Errorf("%s: %+v pins %v err %v", l, u, pins, err)
		}
	}
}

// A pin in upstream_settings.tls applies to every encrypted upstream and the
// whitelist resolver; an upstream can replace it or clear it with [].
func TestTLSPolicy_GlobalPin(t *testing.T) {
	other := strings.Repeat("11", 32)
	cfg := tlsCfg(t, `
[[upstream]]
address = "b.example:853"
protocol = "dot"
tls = { cert_sha256 = ["`+other+`"] }

[[upstream]]
address = "c.example:853"
protocol = "dot"
tls = { cert_sha256 = [], verify_certificates = true }

[upstream_settings.tls]
verify_certificates = false
cert_sha256 = ["`+testPin+`"]
`)
	warns, errs := cfg.Validate()
	if len(errs) != 0 {
		t.Fatalf("errors %v", errs)
	}
	pins := func(i int) [][32]byte {
		p, err := cfg.UpstreamTLS(cfg.Upstream[i]).Pins()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := pins(0); len(p) != 1 || p[0] != testPinBytes {
		t.Errorf("upstream[0] pins %x, want the global pin", p)
	}
	if p := pins(1); len(p) != 1 || p[0] == testPinBytes {
		t.Errorf("upstream[1] pins %x, want its own pin only", p)
	}
	if p := pins(2); len(p) != 0 || !cfg.UpstreamTLS(cfg.Upstream[2]).Verify() {
		t.Errorf("upstream[2] pins %x, want none (cleared) with verification on", p)
	}
	if p, _ := cfg.WhitelistTLS().Pins(); len(p) != 1 {
		t.Errorf("whitelist pins %x, want the global pin", p)
	}
	// Verification is off globally but every upstream is pinned or verified.
	if hasWarning(warns, "certificate verification is off") {
		t.Errorf("warnings %v", warns)
	}
}

// Contradictory or impossible TLS settings are reported in full, and only
// the first problem of a chain (min above max) is reported for it.
func TestTLSPolicy_ConflictingSettings(t *testing.T) {
	const u = "upstream[1] b.example:853: tls: "
	tests := []struct {
		name, tls string
		want      string
	}{
		{"pqc capped at TLS 1.2", `{ profile = "pqc", max_version = "1.2" }`, u + `max_version 1.2 is below profile "pqc", which needs TLS 1.3`},
		{"min above max", `{ profile = "all", min_version = "1.2", max_version = "1.0" }`, u + "min_version 1.2 is above max_version 1.0"},
		{"TLS 1.2 with only post-quantum groups", `{ profile = "legacy", max_version = "1.2", key_exchange = ["X25519MLKEM768"] }`,
			u + "TLS 1.2 needs a classical key_exchange group: X25519, P-256, P-384, P-521"},
		{"modern opened to TLS 1.2", `{ min_version = "1.2" }`, u + `TLS 1.2 needs cipher_suites; set them or use profile = "legacy"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := tlsCfg(t, "[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\ntls = "+tt.tls+"\n").Validate()
			if len(errs) != 1 || errs[0] != tt.want {
				t.Errorf("errors %q, want exactly %q", errs, tt.want)
			}
		})
	}
}

// Wrong value types and malformed files stop the load with the decoder's
// error, naming the key and line; nothing panics.
func TestTLSPolicy_MalformedValues(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"profile number", "tls = { profile = 5 }", `"upstream.tls.profile"`},
		{"verify string", `tls = { verify_certificates = "no" }`, `"upstream.tls.verify_certificates"`},
		{"pin not a list", `tls = { cert_sha256 = "ab" }`, `"upstream.tls.cert_sha256"`},
		{"tls not a table", `tls = "pqc"`, `"upstream.tls"`},
		{"version number", "tls = { max_version = 1.3 }", `"upstream.tls.max_version"`},
		{"duplicate key", `tls = { profile = "pqc", profile = "modern" }`, "already been defined"},
		{"control characters", "tls = { profile = \"\x00\" }", "control characters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfigString(t, "[[upstream]]\naddress = \"a.example:853\"\nprotocol = \"dot\"\n"+tc.body+"\n")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err=%v, want it to name %s", err, tc.want)
			}
		})
	}
}

// A listener table that leaves profile out, here or in a config built without
// DefaultConfig, still gets the listener default, not the upstream one.
func TestTLSPolicy_ListenerDefaultWithoutProfile(t *testing.T) {
	cfg := tlsCfg(t, "[downstream.tls]\nmin_version = \"1.3\"\n[downstream.dot.tls]\nmax_version = \"1.3\"\n")
	if got := cfg.DoTTLS().Profile; got != "legacy" {
		t.Errorf("DoTTLS profile=%q, want legacy", got)
	}
	bare := &Config{}
	for name, s := range map[string]tlspolicy.Settings{"dot": bare.DoTTLS(), "doh": bare.DoHTLS()} {
		p, _, err := tlspolicy.Compile(s)
		if err != nil || p.MinVersion != tls.VersionTLS12 {
			t.Errorf("%s on an empty Config: %v, %v; want TLS 1.2 allowed", name, p, err)
		}
	}
}

// RFC 8484 s5 requires https. A DoH upstream at an http:// address is only
// accepted with certificate verification explicitly off, and never with a
// pin, which plain HTTP cannot check.
func TestTLSPolicy_PlainHTTPDoH(t *testing.T) {
	const up = "[[upstream]]\naddress = \"http://b.example/dns-query\"\nprotocol = \"doh\"\n"
	const label = "upstream[1] http://b.example/dns-query"
	tests := []struct {
		name     string
		extra    string
		wantErr  string
		wantWarn string
	}{
		{"verification on by default", up, label + ": http:// needs verify_certificates = false", ""},
		{"verification on explicitly", up + "tls = { verify_certificates = true }\n", label + ": http:// needs verify_certificates = false", ""},
		{"upper-case scheme", strings.Replace(up, "http://b", "HTTP://b", 1), "upstream[1] HTTP://b.example/dns-query: http:// needs verify_certificates = false", ""},
		{"verification off", up + "tls = { verify_certificates = false }\n", "", label + ": plain HTTP, not encrypted"},
		{"verification off globally", "[upstream_settings.tls]\nverify_certificates = false\n" + up, "", label + ": plain HTTP, not encrypted"},
		{"pin", up + "tls = { verify_certificates = false, cert_sha256 = [\"" + testPin + "\"] }\n", label + ": cert_sha256 cannot be checked over http://", ""},
		{"whitelist", "[whitelist]\nenabled = true\nlist_files = [\"x\"]\nresolver_address = \"http://w.example/dns-query\"\n",
			"whitelist resolver: http:// needs verify_certificates = false", ""},
		{"whitelist off", "[whitelist]\nenabled = true\nlist_files = [\"x\"]\nresolver_address = \"http://w.example/dns-query\"\n[whitelist.tls]\nverify_certificates = false\n",
			"", "whitelist resolver: plain HTTP, not encrypted"},
		{"whitelist disabled", "[whitelist]\nresolver_address = \"http://w.example/dns-query\"\n", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			warns, errs := tlsCfg(t, tt.extra).Validate()
			var httpErrs []string
			for _, e := range errs {
				if strings.Contains(e, "http://") || strings.Contains(e, "HTTP://") {
					httpErrs = append(httpErrs, e)
				}
			}
			switch {
			case tt.wantErr == "" && len(httpErrs) > 0:
				t.Errorf("unexpected errors %v", httpErrs)
			case tt.wantErr != "" && (len(httpErrs) != 1 || httpErrs[0] != tt.wantErr):
				t.Errorf("errors %v, want only %q", httpErrs, tt.wantErr)
			}
			if tt.wantWarn != "" && !hasWarning(warns, tt.wantWarn) {
				t.Errorf("warnings %v, want %q", warns, tt.wantWarn)
			}
			// The plain-HTTP warning replaces the certificate one.
			for _, w := range warns {
				if strings.Contains(w, "http://") && strings.Contains(w, "certificate verification is off") {
					t.Errorf("redundant warning %q", w)
				}
			}
		})
	}
}
