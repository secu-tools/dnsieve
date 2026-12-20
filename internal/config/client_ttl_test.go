// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package config

import (
	"fmt"
	"math"
	"testing"
)

// The TTL settings and their defaults.
func TestDefaultConfig_TTLSettings(t *testing.T) {
	c := DefaultConfig().Cache
	for name, got := range map[string][2]int{
		"min_ttl":            {c.MinTTL, 60},
		"blocked_ttl":        {c.BlockedTTL, 86400},
		"client_min_ttl":     {c.ClientMinTTL, 0},
		"client_blocked_ttl": {c.ClientBlockedTTL, 86400},
		"negative_min_ttl":   {c.NegativeMinTTL, 600},
	} {
		if got[0] != got[1] {
			t.Errorf("default %s = %d, want %d", name, got[0], got[1])
		}
	}
}

func TestDefaultConfigContent_TTLSettingsMatchDefaults(t *testing.T) {
	cfg, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatalf("load default content: %v", err)
	}
	want := DefaultConfig().Cache
	if cfg.Cache != want {
		t.Errorf("default config file [cache] = %+v, want %+v", cfg.Cache, want)
	}
}

func TestLoad_TTLSettingsOmittedKeepDefaults(t *testing.T) {
	cfg, err := loadConfigString(t, "[cache]\nenabled = true\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Cache.ClientMinTTL != 0 || cfg.Cache.ClientBlockedTTL != 86400 || cfg.Cache.NegativeMinTTL != 600 || cfg.Cache.MinTTL != 60 {
		t.Errorf("cache = %+v, want the defaults", cfg.Cache)
	}
}

func TestLoad_TTLSettingsExplicitZeroKept(t *testing.T) {
	// 0 means something for each of these: pass through, a 0s block, leave
	// the SOA alone. applyDefaults must not replace it.
	cfg, err := loadConfigString(t, "[cache]\nclient_min_ttl = 0\nclient_blocked_ttl = 0\nnegative_min_ttl = 0\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Cache.ClientMinTTL != 0 || cfg.Cache.ClientBlockedTTL != 0 || cfg.Cache.NegativeMinTTL != 0 {
		t.Errorf("cache = %+v, want the explicit zeros", cfg.Cache)
	}
}

func TestLoad_TTLSettingsValues(t *testing.T) {
	cfg, err := loadConfigString(t, "[cache]\nclient_min_ttl = 600\nclient_blocked_ttl = 3600\nnegative_min_ttl = 900\nmin_ttl = 60\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	c := cfg.Cache
	if c.ClientMinTTL != 600 || c.ClientBlockedTTL != 3600 || c.NegativeMinTTL != 900 || c.MinTTL != 60 {
		t.Errorf("cache = %+v", c)
	}
}

func TestLoad_ServerTTLZeroKept(t *testing.T) {
	// min_ttl 0 is no floor, blocked_ttl 0 is no caching.
	cfg, err := loadConfigString(t, "[cache]\nmin_ttl = 0\nblocked_ttl = 0\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Cache.MinTTL != 0 || cfg.Cache.BlockedTTL != 0 {
		t.Errorf("min_ttl=%d blocked_ttl=%d, want the explicit zeros", cfg.Cache.MinTTL, cfg.Cache.BlockedTTL)
	}
}

func TestApplyDefaults_LeavesTTLSettings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.MinTTL, cfg.Cache.BlockedTTL = 0, 0
	applyDefaults(cfg)
	if cfg.Cache.MinTTL != 0 || cfg.Cache.BlockedTTL != 0 {
		t.Errorf("applyDefaults changed min_ttl=%d blocked_ttl=%d", cfg.Cache.MinTTL, cfg.Cache.BlockedTTL)
	}
}

func TestValidate_ClientTTLSettingsRange(t *testing.T) {
	bad := []int{-1}
	// Above the maximum only exists where int is wider than 32 bits; on
	// 32-bit platforms MaxRecordTTL is already the largest int.
	if above := int64(MaxRecordTTL) + 1; above <= math.MaxInt {
		bad = append(bad, int(above))
	}
	for _, name := range []string{"min_ttl", "blocked_ttl", "client_min_ttl", "client_blocked_ttl", "negative_min_ttl"} {
		for _, v := range bad {
			cfg := DefaultConfig()
			switch name {
			case "min_ttl":
				cfg.Cache.MinTTL = v
			case "blocked_ttl":
				cfg.Cache.BlockedTTL = v
			case "client_min_ttl":
				cfg.Cache.ClientMinTTL = v
			case "client_blocked_ttl":
				cfg.Cache.ClientBlockedTTL = v
			case "negative_min_ttl":
				cfg.Cache.NegativeMinTTL = v
			}
			_, errs := cfg.Validate()
			if !hasError(errs, fmt.Sprintf("cache %s=%d", name, v)) {
				t.Errorf("%s=%d: expected an error, got %v", name, v, errs)
			}
		}
	}
}

func TestValidate_ClientTTLSettingsBoundsAccepted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.ClientMinTTL = 0
	cfg.Cache.ClientBlockedTTL = MaxRecordTTL
	cfg.Cache.NegativeMinTTL = MaxRecordTTL
	if _, errs := cfg.Validate(); hasError(errs, "ttl") {
		t.Errorf("unexpected TTL error: %v", errs)
	}
}
