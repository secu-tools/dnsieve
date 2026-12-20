// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// configurationDoc returns docs/configuration.md. Line endings are normalized:
// git checks the file out with CRLF on Windows.
func configurationDoc(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// commentedSetting matches a setting the generated config comments out: no
// space after the "#", which notes and examples have.
var commentedSetting = regexp.MustCompile(`^#(\[|[a-z0-9_]+ = )`)

// uncommentedDefaultConfig returns the generated config with every
// commented-out setting active. Notes and examples stay comments.
func uncommentedDefaultConfig() string {
	lines := strings.Split(DefaultConfigContent(), "\n")
	inList := false
	for i, l := range lines {
		if !inList && !commentedSetting.MatchString(l) {
			continue
		}
		lines[i] = strings.TrimPrefix(l, "#")
		if inList {
			inList = lines[i] != "]"
		} else {
			inList = strings.HasSuffix(l, "= [")
		}
	}
	return strings.Join(lines, "\n")
}

// settingsTOML returns every setting of cfg as TOML, without empty lists: a
// list left out and one set to [] mean the same.
func settingsTOML(t *testing.T, cfg *Config) string {
	t.Helper()
	b, err := toml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return regexp.MustCompile(`(?m)^\s*\w+ = \[\]\n`).ReplaceAllString(string(b), "")
}

// The generated config gives the defaults both as written and with every
// commented-out setting uncommented, so no "#key = value" line can drift from
// DefaultConfig. Only two things differ: bootstrap_ip_family is "ipv4" in the
// file and "auto" without it, and the upstreams are only in the file.
func TestDefaultConfigContent_CommentedSettingsAreDefaults(t *testing.T) {
	def := DefaultConfig()
	if got := def.UpstreamSettings.BootstrapIPFamily; got != "auto" {
		t.Errorf("default bootstrap_ip_family = %q, want auto", got)
	}
	want := settingsTOML(t, def)
	for name, content := range map[string]string{
		"as generated": DefaultConfigContent(),
		"uncommented":  uncommentedDefaultConfig(),
	} {
		cfg, err := loadConfigString(t, content)
		if err != nil {
			t.Fatalf("%s: load: %v", name, err)
		}
		if got := cfg.UpstreamSettings.BootstrapIPFamily; got != "ipv4" {
			t.Errorf("%s: bootstrap_ip_family = %q, want ipv4", name, got)
		}
		if len(cfg.unknown) != 0 {
			t.Errorf("%s: unknown settings %v", name, cfg.unknown)
		}
		cfg.UpstreamSettings.BootstrapIPFamily = "auto"
		cfg.Upstream = nil
		if got := settingsTOML(t, cfg); got != want {
			t.Errorf("%s: settings differ from DefaultConfig\ngot:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

// Outside the upstreams, only a setting that differs from its default is
// active in the generated config.
func TestDefaultConfigContent_OnlyNonDefaultsActive(t *testing.T) {
	var active []string
	_, settings, ok := strings.Cut(DefaultConfigContent(), "\n[upstream_settings]\n")
	if !ok {
		t.Fatal("no [upstream_settings] in the generated config")
	}
	for _, l := range strings.Split(settings, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "[") {
			active = append(active, l)
		}
	}
	if want := []string{`bootstrap_ip_family = "ipv4"`}; !slices.Equal(active, want) {
		t.Errorf("active settings %q, want %q", active, want)
	}
}
