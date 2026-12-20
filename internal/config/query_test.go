// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// validateErrs returns the errors and warnings Validate gives the default
// config after mutate.
func validateErrs(mutate func(*Config)) (warnings, errs []string) {
	cfg := validConfig()
	mutate(cfg)
	return cfg.Validate()
}

func TestValidate_QueryHandling(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*QueryHandlingConfig)
		ok     bool
	}{
		{"defaults", func(*QueryHandlingConfig) {}, true},
		{"forward", func(q *QueryHandlingConfig) { q.ANYQueries = ANYForward }, true},
		{"minimal_udp", func(q *QueryHandlingConfig) { q.ANYQueries = ANYMinimalUDP }, true},
		{"unknown mode", func(q *QueryHandlingConfig) { q.ANYQueries = "refuse" }, false},
		{"empty mode", func(q *QueryHandlingConfig) { q.ANYQueries = "" }, false},
		{"TTL 0", func(q *QueryHandlingConfig) { q.ANYTTL = 0 }, true},
		{"TTL at the maximum", func(q *QueryHandlingConfig) { q.ANYTTL = MaxRecordTTL }, true},
		{"negative TTL", func(q *QueryHandlingConfig) { q.ANYTTL = -1 }, false},
	}
	// A TTL past the maximum does not fit a 32-bit int.
	if above := int64(MaxRecordTTL) + 1; above <= math.MaxInt {
		cases = append(cases, struct {
			name   string
			mutate func(*QueryHandlingConfig)
			ok     bool
		}{"TTL over the maximum", func(q *QueryHandlingConfig) { q.ANYTTL = int(above) }, false})
	}
	for _, tc := range cases {
		_, errs := validateErrs(func(c *Config) { tc.mutate(&c.QueryHandling) })
		if (len(errs) == 0) != tc.ok {
			t.Errorf("%s: errors %q, want ok=%v", tc.name, errs, tc.ok)
		}
	}
}

func TestValidate_RateLimit(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*RateLimitConfig)
		ok     bool
	}{
		{"defaults", func(*RateLimitConfig) {}, true},
		{"off", func(r *RateLimitConfig) { r.QueriesPerSecond = 0 }, true},
		{"negative rate", func(r *RateLimitConfig) { r.QueriesPerSecond = -1 }, false},
		{"burst 0", func(r *RateLimitConfig) { r.Burst = 0 }, true},
		{"negative burst", func(r *RateLimitConfig) { r.Burst = -1 }, false},
		{"IPv4 /1", func(r *RateLimitConfig) { r.IPv4Prefix = 1 }, true},
		{"IPv4 /0", func(r *RateLimitConfig) { r.IPv4Prefix = 0 }, false},
		{"IPv4 /33", func(r *RateLimitConfig) { r.IPv4Prefix = 33 }, false},
		{"IPv6 /128", func(r *RateLimitConfig) { r.IPv6Prefix = 128 }, true},
		{"IPv6 /0", func(r *RateLimitConfig) { r.IPv6Prefix = 0 }, false},
		{"IPv6 /129", func(r *RateLimitConfig) { r.IPv6Prefix = 129 }, false},
		{"truncate 0", func(r *RateLimitConfig) { r.UDPTruncateEvery = 0 }, true},
		{"negative truncate", func(r *RateLimitConfig) { r.UDPTruncateEvery = -1 }, false},
		{"empty exempt", func(r *RateLimitConfig) { r.Exempt = nil }, true},
		{"bad exempt", func(r *RateLimitConfig) { r.Exempt = []string{"10.0.0.0/33"} }, false},
	} {
		_, errs := validateErrs(func(c *Config) { tc.mutate(&c.Downstream.RateLimit) })
		if (len(errs) == 0) != tc.ok {
			t.Errorf("%s: errors %q, want ok=%v", tc.name, errs, tc.ok)
		}
	}
}

func TestValidate_Forwarded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ForwardedConfig)
		ok     bool
		warn   string
	}{
		{"defaults", func(*ForwardedConfig) {}, true, ""},
		{"Forwarded", func(f *ForwardedConfig) { f.Header = "Forwarded" }, true, ""},
		{"x-real-ip in any case", func(f *ForwardedConfig) { f.Header = "x-real-ip" }, true, ""},
		{"unknown header", func(f *ForwardedConfig) { f.Header = "True-Client-IP" }, false, ""},
		{"bad proxy", func(f *ForwardedConfig) { f.TrustedProxies = []string{"proxy.example"} }, false, ""},
		{"off ignores the rest", func(f *ForwardedConfig) { f.Enabled = false; f.Header = "nope" }, true, ""},
		{"trusting everyone warns", func(f *ForwardedConfig) { f.TrustedProxies = []string{"0.0.0.0/0"} }, true, "trusts every address"},
		{"trusting no one warns", func(f *ForwardedConfig) { f.TrustedProxies = nil }, true, "trusted_proxies is empty"},
	} {
		warnings, errs := validateErrs(func(c *Config) { tc.mutate(&c.Downstream.DoH.Forwarded) })
		if (len(errs) == 0) != tc.ok {
			t.Errorf("%s: errors %q, want ok=%v", tc.name, errs, tc.ok)
		}
		if tc.warn != "" && !strings.Contains(strings.Join(warnings, "\n"), tc.warn) {
			t.Errorf("%s: warnings %q, want one about %q", tc.name, warnings, tc.warn)
		}
	}
}

func TestForwarded_CanonicalHeader(t *testing.T) {
	for in, want := range map[string]string{
		"X-Forwarded-For": HeaderXForwardedFor, "x-forwarded-for": HeaderXForwardedFor, " X-FORWARDED-FOR ": HeaderXForwardedFor,
		"forwarded": HeaderForwarded, "X-Real-IP": HeaderXRealIP, "x-real-ip": HeaderXRealIP,
		"": "", "X-Forwarded": "", "CF-Connecting-IP": "",
	} {
		if got := (ForwardedConfig{Header: in}).CanonicalHeader(); got != want {
			t.Errorf("CanonicalHeader(%q) = %q, want %q", in, got, want)
		}
	}
}

// The generated file shows every new key at its default, and a file without
// the new sections gets the defaults too.
func TestGeneratedFile_QuerySettings(t *testing.T) {
	def := DefaultConfig()
	gen, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatalf("load generated: %v", err)
	}
	if !reflect.DeepEqual(gen.QueryHandling, def.QueryHandling) {
		t.Errorf("query_handling = %+v, want %+v", gen.QueryHandling, def.QueryHandling)
	}
	if !reflect.DeepEqual(gen.Downstream.RateLimit, def.Downstream.RateLimit) {
		t.Errorf("downstream.rate_limit = %+v, want %+v", gen.Downstream.RateLimit, def.Downstream.RateLimit)
	}
	if !reflect.DeepEqual(gen.Downstream.DoH.Forwarded, def.Downstream.DoH.Forwarded) {
		t.Errorf("downstream.doh.forwarded = %+v, want %+v", gen.Downstream.DoH.Forwarded, def.Downstream.DoH.Forwarded)
	}
	for _, k := range []string{"[query_handling]", "any_queries", "any_ttl", "scrub_responses",
		"[downstream.rate_limit]", "queries_per_second", "udp_truncate_every",
		"[downstream.doh.forwarded]", "trusted_proxies"} {
		if !strings.Contains(DefaultConfigContent(), k) {
			t.Errorf("generated file does not document %s", k)
		}
	}

	old, err := loadConfigString(t, "[downstream.plain]\nenabled = true\n")
	if err != nil {
		t.Fatalf("load minimal: %v", err)
	}
	if !reflect.DeepEqual(old.QueryHandling, def.QueryHandling) ||
		!reflect.DeepEqual(old.Downstream.RateLimit, def.Downstream.RateLimit) ||
		!reflect.DeepEqual(old.Downstream.DoH.Forwarded, def.Downstream.DoH.Forwarded) {
		t.Error("a file without the new sections does not get their defaults")
	}
}

// Settings a file gives replace the defaults, lists included.
func TestLoad_QuerySettings(t *testing.T) {
	cfg, err := loadConfigString(t, `
[[upstream]]
address = "9.9.9.9:53"
protocol = "udp"

[downstream.doh.forwarded]
enabled = true
header = "forwarded"
trusted_proxies = ["10.0.0.5"]

[downstream.rate_limit]
queries_per_second = 100
burst = 0
ipv4_prefix = 24
ipv6_prefix = 56
udp_truncate_every = 0
exempt = []

[query_handling]
any_queries = "forward"
any_ttl = 60
scrub_responses = false
`)
	if err != nil {
		t.Fatal(err)
	}
	f := cfg.Downstream.DoH.Forwarded
	if f.CanonicalHeader() != HeaderForwarded || len(f.TrustedProxies) != 1 {
		t.Errorf("forwarded = %+v", f)
	}
	r := cfg.Downstream.RateLimit
	if r.QueriesPerSecond != 100 || r.Burst != 0 || r.IPv4Prefix != 24 || r.IPv6Prefix != 56 || r.UDPTruncateEvery != 0 || len(r.Exempt) != 0 {
		t.Errorf("rate_limit = %+v", r)
	}
	q := cfg.QueryHandling
	if q.ANYQueries != ANYForward || q.ANYTTL != 60 || q.ScrubResponses {
		t.Errorf("query_handling = %+v", q)
	}
	if w, errs := cfg.Validate(); len(errs) != 0 {
		t.Errorf("errors %q (warnings %q)", errs, w)
	}
}
