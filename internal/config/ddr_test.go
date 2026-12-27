// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"strings"
	"testing"
)

func TestDDR_Validate(t *testing.T) {
	long := strings.Repeat("a", 63)
	tests := []struct {
		name     string
		hostname string
		disabled bool
		exclude  []string
		target   string
		warn     string
		err      string
	}{
		{name: "name", hostname: "dns.example.net", target: "dns.example.net."},
		{name: "case and trailing dot", hostname: " DNS.Example.Net. ", target: "dns.example.net."},
		{name: "one label", hostname: "router", target: "router."},
		{name: "internationalized", hostname: "b\u00fccher.example", target: "xn--bcher-kva.example."},
		{name: "longest label", hostname: long + ".example", target: long + ".example."},
		{name: "not set", warn: "no effect without ddr.hostname"},
		{name: "not set, disabled", disabled: true},
		{name: "root", hostname: ".", err: "not a valid host name"},
		{name: "empty label", hostname: "dns..example", err: "not a valid host name"},
		{name: "underscore", hostname: "_dns.example", err: "not a valid host name"},
		{name: "space", hostname: "dns example", err: "not a valid host name"},
		{name: "URL", hostname: "https://dns.example.net", err: "not a valid host name"},
		{name: "label too long", hostname: long + "a.example", err: "not a valid host name"},
		{name: "name too long", hostname: strings.Repeat(long+".", 4) + "example", err: "not a valid host name"},
		{name: "IPv4 address", hostname: "192.0.2.1", err: "is an address"},
		{name: "IPv6 address", hostname: "2001:db8::1", err: "is an address"},
		{name: "resolver.arpa", hostname: "Resolver.ARPA", err: "reserves resolver.arpa"},
		{name: "under resolver.arpa", hostname: "dns.resolver.arpa.", err: "reserves resolver.arpa"},
		{name: "local zone", hostname: "dns.home.arpa", target: "dns.home.arpa.", warn: `in the local zone "home.arpa"`},
		{name: "local zone excluded", hostname: "dns.home.arpa", exclude: []string{"home.arpa"}, target: "dns.home.arpa."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.DDR = DDRConfig{Enabled: !tt.disabled, Hostname: tt.hostname}
			cfg.LocalZones.Exclude = tt.exclude
			if got := cfg.DDR.TargetName(); got != tt.target {
				t.Errorf("TargetName() = %q, want %q", got, tt.target)
			}
			warns, errs := cfg.validateDDR()
			checkOne(t, "warnings", warns, tt.warn)
			checkOne(t, "errors", errs, tt.err)
		})
	}
}

// checkOne fails unless got is one message holding want, or none for "".
func checkOne(t *testing.T, what string, got []string, want string) {
	t.Helper()
	if want == "" {
		if len(got) != 0 {
			t.Errorf("%s %v, want none", what, got)
		}
		return
	}
	if len(got) != 1 || !strings.Contains(got[0], want) {
		t.Errorf("%s %v, want one with %q", what, got, want)
	}
}

// A file from before the setting still starts, with a warning.
func TestDDR_LoadedFromFile(t *testing.T) {
	const upstream = "[[upstream]]\naddress = \"https://dns.quad9.net/dns-query\"\nprotocol = \"doh\"\n"
	for _, tt := range []struct{ toml, target, warn string }{
		{"[ddr]\nenabled = true\n", "", "no effect without ddr.hostname"},
		{"[ddr]\nenabled = true\nhostname = \"dns.example.net\"\n", "dns.example.net.", ""},
	} {
		cfg, err := loadConfigString(t, upstream+tt.toml)
		if err != nil {
			t.Fatal(err)
		}
		warns, errs := cfg.Validate()
		if len(errs) != 0 {
			t.Errorf("errors %v, want none", errs)
		}
		var ddr []string
		for _, w := range warns {
			if strings.Contains(w, "ddr") {
				ddr = append(ddr, w)
			}
		}
		checkOne(t, "ddr warnings", ddr, tt.warn)
		if got := cfg.DDR.TargetName(); got != tt.target {
			t.Errorf("TargetName() = %q, want %q", got, tt.target)
		}
	}
}
