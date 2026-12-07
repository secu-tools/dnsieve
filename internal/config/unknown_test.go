// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"reflect"
	"strings"
	"testing"
)

// unknownWarnings returns the names in the unknown-setting warnings.
func unknownWarnings(warns []string) []string {
	var out []string
	for _, w := range warns {
		if name, ok := strings.CutPrefix(w, "Unknown setting: "); ok {
			out = append(out, name)
		}
	}
	return out
}

func TestUnknownSettings_WarnedAndIgnored(t *testing.T) {
	withExampleDeprecated(t)
	src := `dfsalfdjsalfdsa_kljfdslajfdsa = 10

[[upstream]]
address = "https://dns.quad9.net/dns-query"
protocol = "doh"
bogus = 1

[[upstream]]
address = "https://dns.google/dns-query"
protocol = "doh"
bogus = 2

[tcp_keepalive]
client_timeout_sec = 60
xyz = 1
example_old_sec = 5

[foo]
bar = 1

[foo.baz]
q = 2

[cache]
"weird key" = 1
`
	cfg, err := loadConfigString(t, src)
	if err != nil {
		t.Fatalf("an unknown setting must not stop loading: %v", err)
	}
	warns, errs := cfg.Validate()
	if len(errs) != 0 {
		t.Errorf("errors %v, want none (unknown settings only warn)", errs)
	}
	// Each named once (the repeated upstream key too), an unknown table
	// rather than its keys, and the deprecated setting left to its own warning.
	want := []string{
		"dfsalfdjsalfdsa_kljfdslajfdsa",
		"upstream.bogus",
		"tcp_keepalive.xyz",
		"foo",
		`cache."weird key"`,
	}
	if got := unknownWarnings(warns); !reflect.DeepEqual(got, want) {
		t.Errorf("unknown settings %q, want %q", got, want)
	}
	if got := deprecationWarnings(warns); len(got) != 1 || got[0] != "Deprecated setting: tcp_keepalive.example_old_sec" {
		t.Errorf("deprecation warnings %v, want the deprecated setting's", got)
	}
	// The known settings around them still apply.
	if len(cfg.Upstream) != 2 || cfg.TCPKeepalive.ClientTimeoutSec != 60 {
		t.Errorf("known settings not applied: %d upstreams, client_timeout_sec %d", len(cfg.Upstream), cfg.TCPKeepalive.ClientTimeoutSec)
	}
}

func TestUnknownSettings_NoneForKnownKeys(t *testing.T) {
	cfg, err := loadConfigString(t, minimalConfig+"\n[tcp_keepalive]\nclient_timeout_sec = 60\nupstream_timeout_sec = 30\n")
	if err != nil {
		t.Fatal(err)
	}
	warns, _ := cfg.Validate()
	// upstream_timeout_sec is deprecated: one deprecation warning, not an
	// unknown-setting one.
	if got := unknownWarnings(warns); len(got) != 0 {
		t.Errorf("unknown-setting warnings %v for known keys", got)
	}
	if got := deprecationWarnings(warns); len(got) != 1 {
		t.Errorf("deprecation warnings %v, want one", got)
	}
}
