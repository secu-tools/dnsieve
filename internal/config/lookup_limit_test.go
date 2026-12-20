// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import "testing"

// upstream_settings.max_concurrent_lookups.

func TestMaxConcurrentLookups_Default(t *testing.T) {
	if got := DefaultConfig().UpstreamSettings.MaxConcurrentLookups; got != 4096 {
		t.Fatalf("default = %d, want 4096", got)
	}
	// A config that does not mention the key keeps the default.
	cfg, err := loadConfigString(t, "[upstream_settings]\ntimeout_ms = 2000\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := cfg.UpstreamSettings.MaxConcurrentLookups; got != 4096 {
		t.Errorf("omitted key = %d, want 4096", got)
	}
	gen, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatalf("load generated: %v", err)
	}
	if got := gen.UpstreamSettings.MaxConcurrentLookups; got != 4096 {
		t.Errorf("generated file = %d, want 4096", got)
	}
}

func TestMaxConcurrentLookups_Parsed(t *testing.T) {
	cfg, err := loadConfigString(t, "[upstream_settings]\nmax_concurrent_lookups = 0\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := cfg.UpstreamSettings.MaxConcurrentLookups; got != 0 {
		t.Errorf("max_concurrent_lookups = %d, want 0 (no limit)", got)
	}
}

func TestMaxConcurrentLookups_Validation(t *testing.T) {
	tests := []struct {
		n       int
		wantErr bool
		wantWrn bool
	}{
		{n: 1024},
		{n: 0},
		{n: 16},
		{n: 15, wantWrn: true},
		{n: 1, wantWrn: true},
		{n: -1, wantErr: true},
	}
	for _, tt := range tests {
		cfg := DefaultConfig()
		cfg.UpstreamSettings.MaxConcurrentLookups = tt.n
		w, e := cfg.Validate()
		if got := hasMessage(e, "max_concurrent_lookups"); got != tt.wantErr {
			t.Errorf("n=%d: errors %v, want error=%v", tt.n, e, tt.wantErr)
		}
		if got := hasMessage(w, "max_concurrent_lookups"); got != tt.wantWrn {
			t.Errorf("n=%d: warnings %v, want warning=%v", tt.n, w, tt.wantWrn)
		}
	}
}
