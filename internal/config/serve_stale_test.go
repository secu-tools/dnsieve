// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"strings"
	"testing"
)

// Serve-stale settings (RFC 8767).

func hasMessage(msgs []string, fragment string) bool {
	for _, m := range msgs {
		if strings.Contains(m, fragment) {
			return true
		}
	}
	return false
}

func TestServeStale_DefaultsOnWithRFCTimers(t *testing.T) {
	c := DefaultConfig().Cache
	if !c.ServeStale {
		t.Error("serve_stale must default to on")
	}
	if c.StaleMaxAge != 86400 || c.StaleTTL != 30 || c.StaleRecheck != 30 || c.StaleClientTimeoutMS != 1800 {
		t.Errorf("defaults = max_age %d, ttl %d, recheck %d, client timeout %d; want 86400, 30, 30, 1800",
			c.StaleMaxAge, c.StaleTTL, c.StaleRecheck, c.StaleClientTimeoutMS)
	}
	if c.FailureTTL != 2 {
		t.Errorf("failure_ttl = %d, want 2", c.FailureTTL)
	}
}

// A config that leaves serve-stale out gets the defaults, except one that
// cannot work with the rest of the file, which is turned off without a
// warning. A setting the file does write is kept, and warned about.
func TestServeStale_OmittedKeys(t *testing.T) {
	tests := []struct {
		name, toml string
		wantOn     bool
		wantTimer  int
		wantWarn   string
	}{
		{name: "nothing set", toml: "[cache]\nenabled = true\n", wantOn: true, wantTimer: 1800},
		{name: "no cache table", toml: "", wantOn: true, wantTimer: 1800},
		{name: "opt out", toml: "[cache]\nserve_stale = false\n", wantTimer: 1800},
		{name: "cache off", toml: "[cache]\nenabled = false\n", wantTimer: 1800},
		{name: "cache off, set", toml: "[cache]\nenabled = false\nserve_stale = true\n", wantOn: true, wantTimer: 1800, wantWarn: "serve_stale=true has no effect"},
		{name: "short upstream timeout", toml: "[upstream_settings]\ntimeout_ms = 1500\n", wantOn: true},
		{name: "equal upstream timeout", toml: "[upstream_settings]\ntimeout_ms = 1800\n", wantOn: true},
		{name: "short upstream timeout, timer set", toml: "[upstream_settings]\ntimeout_ms = 1500\n[cache]\nstale_client_timeout_ms = 1800\n", wantOn: true, wantTimer: 1800, wantWarn: "never fires"},
		{name: "timer off", toml: "[cache]\nstale_client_timeout_ms = 0\n", wantOn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadConfigString(t, tt.toml)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if c := cfg.Cache; c.ServeStale != tt.wantOn || c.StaleClientTimeoutMS != tt.wantTimer {
				t.Errorf("serve_stale=%v stale_client_timeout_ms=%d, want %v and %d", c.ServeStale, c.StaleClientTimeoutMS, tt.wantOn, tt.wantTimer)
			}
			w, e := cfg.validateServeStale()
			if len(e) > 0 {
				t.Errorf("errors %v", e)
			}
			if tt.wantWarn == "" && len(w) > 0 {
				t.Errorf("warnings %v about settings the file does not write", w)
			}
			if tt.wantWarn != "" && !hasMessage(w, tt.wantWarn) {
				t.Errorf("warnings %v, want %q", w, tt.wantWarn)
			}
		})
	}
}

func TestServeStale_GeneratedFile(t *testing.T) {
	gen, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatalf("load generated: %v", err)
	}
	g := gen.Cache
	if !g.ServeStale || g.StaleMaxAge != 86400 || g.StaleTTL != 30 || g.StaleRecheck != 30 || g.StaleClientTimeoutMS != 1800 {
		t.Errorf("generated file: %+v, want serve-stale on at 86400/30/30/1800", g)
	}
	if w, e := gen.Validate(); len(e) > 0 || hasMessage(w, "stale") {
		t.Errorf("generated file: warnings %v errors %v", w, e)
	}
}

func TestServeStale_Validation(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(*CacheConfig)
		wantErr string
		wantWrn string
	}{
		{name: "rfc values", edit: func(c *CacheConfig) {}},
		{name: "max age 0", edit: func(c *CacheConfig) { c.StaleMaxAge = 0 }, wantErr: "stale_max_age=0"},
		{name: "max age over a week", edit: func(c *CacheConfig) { c.StaleMaxAge = 604801 }, wantErr: "stale_max_age=604801"},
		{name: "max age a week", edit: func(c *CacheConfig) { c.StaleMaxAge = 604800 }},
		// RFC 8767 section 4: the stale TTL MUST be greater than 0.
		{name: "ttl 0", edit: func(c *CacheConfig) { c.StaleTTL = 0 }, wantErr: "stale_ttl=0"},
		{name: "ttl 1", edit: func(c *CacheConfig) { c.StaleTTL = 1 }},
		{name: "ttl too long", edit: func(c *CacheConfig) { c.StaleTTL = 3601 }, wantErr: "stale_ttl=3601"},
		{name: "recheck 0", edit: func(c *CacheConfig) { c.StaleRecheck = 0 }, wantErr: "stale_recheck=0"},
		// RFC 2308 section 7 via RFC 8767 section 6: at most 5 minutes.
		{name: "recheck over 5 min", edit: func(c *CacheConfig) { c.StaleRecheck = 301 }, wantErr: "stale_recheck=301"},
		{name: "recheck below rfc", edit: func(c *CacheConfig) { c.StaleRecheck = 10 }, wantWrn: "stale_recheck=10"},
		// RFC 9520 section 3.2: at least 1 second, at most 5 minutes.
		{name: "failure 0", edit: func(c *CacheConfig) { c.FailureTTL = 0 }, wantErr: "failure_ttl=0"},
		{name: "failure 5 min", edit: func(c *CacheConfig) { c.FailureTTL, c.StaleRecheck = 300, 300 }},
		{name: "failure above recheck", edit: func(c *CacheConfig) { c.FailureTTL = 31 }, wantWrn: "failure_ttl=31 is above stale_recheck=30"},
		{name: "failure over 5 min", edit: func(c *CacheConfig) { c.FailureTTL = 301 }, wantErr: "failure_ttl=301"},
		{name: "client timeout negative", edit: func(c *CacheConfig) { c.StaleClientTimeoutMS = -1 }, wantErr: "stale_client_timeout_ms=-1"},
		{name: "client timeout not below upstream", edit: func(c *CacheConfig) { c.StaleClientTimeoutMS = 2000 }, wantWrn: "never fires"},
		{name: "cache off", edit: func(c *CacheConfig) { c.Enabled = false }, wantWrn: "serve_stale=true has no effect"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Cache.ServeStale = true
			cfg.Cache.StaleClientTimeoutMS = 1800
			tt.edit(&cfg.Cache)
			w, e := cfg.validateServeStale()
			if tt.wantErr == "" && len(e) > 0 {
				t.Errorf("unexpected errors %v", e)
			}
			if tt.wantErr != "" && !hasMessage(e, tt.wantErr) {
				t.Errorf("errors %v, want one containing %q", e, tt.wantErr)
			}
			if tt.wantWrn == "" && len(w) > 0 {
				t.Errorf("unexpected warnings %v", w)
			}
			if tt.wantWrn != "" && !hasMessage(w, tt.wantWrn) {
				t.Errorf("warnings %v, want one containing %q", w, tt.wantWrn)
			}
		})
	}
}

// The settings are checked even while serve_stale is off, so a mistake
// shows before it is turned on; the timer warnings only apply when on.
func TestServeStale_CheckedWhileOff(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Cache.ServeStale = false
	cfg.Cache.StaleTTL = 0
	cfg.Cache.StaleClientTimeoutMS = 5000
	w, e := cfg.validateServeStale()
	if !hasMessage(e, "stale_ttl=0") {
		t.Errorf("errors %v, want the stale_ttl error while off", e)
	}
	if len(w) > 0 {
		t.Errorf("warnings %v while serve_stale is off", w)
	}
	if _, errs := cfg.Validate(); !hasMessage(errs, "stale_ttl=0") {
		t.Errorf("Validate errors %v, want stale_ttl", errs)
	}
}
