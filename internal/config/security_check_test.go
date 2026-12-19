// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Security regression tests for config handling: file permissions (SEC-06)
// and validation of the access control, limit and CORS settings.
package config

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// SEC-06: the generated config file is readable by its owner only.
func TestSecurity_GeneratedConfigIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits do not describe Windows ACLs")
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	t.Cleanup(func() { SetConfigFile("") })

	if _, err := GenerateDefaultConfig(path); err != nil {
		t.Fatalf("GenerateDefaultConfig: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		t.Errorf("config file mode = %o; want 0600", mode)
	}
}

// SEC-06: a private key in a file others can read draws a warning; the same
// file at 0600 does not.
func TestSecurity_WorldReadableKeyWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits do not describe Windows ACLs")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	keyPath := filepath.Join(dir, "key.pem")
	for _, p := range []string{cfgPath, keyPath} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	c := DefaultConfig()
	c.path = cfgPath
	c.Downstream.TLS.KeyBase64 = "a2V5"
	c.Downstream.TLS.KeyFile = keyPath
	w, _ := c.validatePermissions()
	if len(w) != 2 {
		t.Fatalf("warnings = %q; want one for the config file and one for the key file", w)
	}

	for _, p := range []string{cfgPath, keyPath} {
		if err := os.Chmod(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if w, _ := c.validatePermissions(); len(w) != 0 {
		t.Errorf("warnings at 0600 = %q; want none", w)
	}
}

// The new settings are validated: an empty or invalid allow list, negative
// limits and malformed origins are errors; allowing everyone, a "*" origin
// and a per-IP limit above the total are warnings. The defaults are clean.
func TestSecurity_AccessControlValidation(t *testing.T) {
	if w, e := DefaultConfig().validateAccessControl(); len(w) != 0 || len(e) != 0 {
		t.Fatalf("defaults: warnings %q errors %q", w, e)
	}

	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		wantErr string
		wantWrn string
	}{
		{"empty allow", func(c *Config) { c.AccessControl.Allow = []string{} }, "access_control.allow is empty", ""},
		{"bad allow", func(c *Config) { c.AccessControl.Allow = []string{"10.0.0.0/33"} }, "access_control.allow", ""},
		{"zoned allow", func(c *Config) { c.AccessControl.Allow = []string{"fe80::1%eth0"} }, "access_control.allow", ""},
		{"allow everyone", func(c *Config) { c.AccessControl.Allow = []string{"0.0.0.0/0", "::/0"} }, "", "open resolver"},
		{"negative total", func(c *Config) { c.Downstream.Limits.MaxConnections = -1 }, "max_connections=-1", ""},
		{"negative per ip", func(c *Config) { c.Downstream.Limits.MaxConnectionsPerIP = -1 }, "max_connections_per_ip=-1", ""},
		{"per ip above total", func(c *Config) {
			c.Downstream.Limits.MaxConnections = 10
			c.Downstream.Limits.MaxConnectionsPerIP = 20
		}, "", "has no effect"},
		{"negative share", func(c *Config) { c.UpstreamSettings.MaxLookupsPerClient = -1 }, "max_lookups_per_client=-1", ""},
		{"bad exempt", func(c *Config) { c.UpstreamSettings.LookupQuotaExempt = []string{"nope"} }, "lookup_quota_exempt", ""},
		{"bad origin", func(c *Config) { c.Downstream.DoH.CORSAllowOrigins = []string{"app.example"} }, "is not an origin", ""},
		{"origin with path", func(c *Config) { c.Downstream.DoH.CORSAllowOrigins = []string{"https://app.example/x"} }, "is not an origin", ""},
		{"star origin", func(c *Config) { c.Downstream.DoH.CORSAllowOrigins = []string{"*"} }, "", "any web page"},
		{"negative entry bytes", func(c *Config) { c.Cache.MaxEntryBytes = -1 }, "max_entry_bytes=-1", ""},
		{"negative max bytes", func(c *Config) { c.Cache.MaxBytes = -1 }, "max_bytes=-1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.mutate(c)
			w, e := c.validateAccessControl()
			if tc.wantErr != "" && !hasMsg(e, tc.wantErr) {
				t.Errorf("errors %q; want one containing %q", e, tc.wantErr)
			}
			if tc.wantErr == "" && len(e) != 0 {
				t.Errorf("unexpected errors %q", e)
			}
			if tc.wantWrn != "" && !hasMsg(w, tc.wantWrn) {
				t.Errorf("warnings %q; want one containing %q", w, tc.wantWrn)
			}
		})
	}
}

// The generated config file carries every new setting with its default, so
// a loaded generated file equals DefaultConfig for them.
func TestSecurity_GeneratedFileHasNewSettings(t *testing.T) {
	gen, err := loadConfigString(t, DefaultConfigContent())
	if err != nil {
		t.Fatalf("load generated: %v", err)
	}
	def := DefaultConfig()
	if !slices.Equal(gen.AccessControl.Allow, def.AccessControl.Allow) {
		t.Errorf("access_control.allow = %q, want %q", gen.AccessControl.Allow, def.AccessControl.Allow)
	}
	if gen.Downstream.Limits != def.Downstream.Limits {
		t.Errorf("downstream.limits = %+v, want %+v", gen.Downstream.Limits, def.Downstream.Limits)
	}
	if gen.UpstreamSettings.MaxLookupsPerClient != def.UpstreamSettings.MaxLookupsPerClient {
		t.Errorf("max_lookups_per_client = %d", gen.UpstreamSettings.MaxLookupsPerClient)
	}
	if gen.Cache.MaxEntryBytes != def.Cache.MaxEntryBytes || gen.Cache.MaxBytes != def.Cache.MaxBytes {
		t.Errorf("cache max_entry_bytes=%d max_bytes=%d", gen.Cache.MaxEntryBytes, gen.Cache.MaxBytes)
	}
	if len(gen.Downstream.DoH.CORSAllowOrigins) != 0 {
		t.Errorf("cors_allow_origins = %q, want empty", gen.Downstream.DoH.CORSAllowOrigins)
	}
	for _, k := range []string{"[access_control]", "[downstream.limits]", "max_lookups_per_client", "lookup_quota_exempt",
		"cors_allow_origins", "max_entry_bytes", "max_bytes"} {
		if !strings.Contains(DefaultConfigContent(), k) {
			t.Errorf("generated file does not document %s", k)
		}
	}
}
