// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

// minimalConfig is a config file that loads and validates without warnings
// of its own beyond what the test adds.
const minimalConfig = `
[[upstream]]
address = "https://dns.quad9.net/dns-query"
protocol = "doh"
`

// exampleDeprecated is a second deprecated setting for the tests, so they
// cover more than the one the list has today.
var exampleDeprecated = DeprecatedSetting{
	Key:     "tcp_keepalive.example_old_sec",
	Reason:  "example of a deprecated setting",
	Version: "1.2.0",
}

// withExampleDeprecated adds exampleDeprecated to DeprecatedSettings for the
// rest of the test.
func withExampleDeprecated(t *testing.T) {
	t.Helper()
	saved := DeprecatedSettings
	DeprecatedSettings = append(append([]DeprecatedSetting(nil), saved...), exampleDeprecated)
	t.Cleanup(func() { DeprecatedSettings = saved })
}

// deprecatedLine is a TOML snippet that sets s, e.g. "[tcp_keepalive]\nupstream_timeout_sec = 120".
// A whole deprecated table gets one key; a key of [[upstream]] goes in a
// second upstream entry.
func deprecatedLine(s DeprecatedSetting, value string) string {
	i := strings.LastIndex(s.Key, ".")
	switch {
	case i < 0:
		return fmt.Sprintf("\n[%s]\nsome_key = %s\n", s.Key, value)
	case s.Key[:i] == "upstream":
		return fmt.Sprintf("\n[[upstream]]\naddress = \"b.example:853\"\nprotocol = \"dot\"\n%s = %s\n", s.Key[i+1:], value)
	}
	return fmt.Sprintf("\n[%s]\n%s = %s\n", s.Key[:i], s.Key[i+1:], value)
}

func deprecationWarnings(warns []string) []string {
	var out []string
	for _, w := range warns {
		if strings.HasPrefix(w, "Deprecated setting: ") {
			out = append(out, w)
		}
	}
	return out
}

func TestDeprecated_WarnsWhenSet(t *testing.T) {
	withExampleDeprecated(t)
	for _, s := range DeprecatedSettings {
		// Any value warns, including one that used to be an error.
		for _, value := range []string{"120", "0", "-1"} {
			cfg, err := loadConfigString(t, minimalConfig+deprecatedLine(s, value))
			if err != nil {
				t.Fatalf("%s = %s: load: %v", s.Key, value, err)
			}
			warns, errs := cfg.Validate()
			if len(errs) > 0 {
				t.Errorf("%s = %s: errors %v, want none (deprecated settings only warn)", s.Key, value, errs)
			}
			got := deprecationWarnings(warns)
			if len(got) != 1 {
				t.Fatalf("%s = %s: deprecation warnings %v, want one", s.Key, value, got)
			}
			if want := "Deprecated setting: " + s.Key; got[0] != want {
				t.Errorf("warning %q, want %q", got[0], want)
			}
			// Reported as deprecated, not as unknown too.
			if u := unknownWarnings(warns); len(u) != 0 {
				t.Errorf("%s = %s: unknown-setting warnings %v, want none", s.Key, value, u)
			}
		}
	}
}

func TestDeprecated_NoWarningWhenUnset(t *testing.T) {
	withExampleDeprecated(t)
	cfg, err := loadConfigString(t, minimalConfig+"\n[tcp_keepalive]\nclient_timeout_sec = 60\n")
	if err != nil {
		t.Fatal(err)
	}
	warns, _ := cfg.Validate()
	if got := deprecationWarnings(warns); len(got) != 0 {
		t.Errorf("deprecation warnings %v for a file that sets no deprecated setting", got)
	}
}

// A deprecated setting is no longer read: Config has no field for it.
func TestDeprecated_NotReadByConfig(t *testing.T) {
	for _, s := range DeprecatedSettings {
		md, err := toml.NewDecoder(bytes.NewReader([]byte(minimalConfig + deprecatedLine(s, "1")))).Decode(DefaultConfig())
		if err != nil {
			t.Fatalf("%s: %v", s.Key, err)
		}
		undecoded := false
		for _, k := range md.Undecoded() {
			if k.String() == s.Key {
				undecoded = true
			}
		}
		if found := deprecatedKeysSet(md.Undecoded()); len(found) != 1 || found[0].Key != s.Key {
			t.Errorf("%s: deprecatedKeysSet found %v", s.Key, found)
		}
		if !undecoded {
			t.Errorf("%s is listed as deprecated but Config still reads it", s.Key)
		}
	}
}

// A new config file is written for this version: it sets no deprecated or
// unknown setting and does not mention any deprecated one.
func TestDeprecated_DefaultConfigHasNone(t *testing.T) {
	withExampleDeprecated(t)
	content := DefaultConfigContent()
	cfg, err := loadConfigString(t, content)
	if err != nil {
		t.Fatalf("default config does not load: %v", err)
	}
	warns, _ := cfg.Validate()
	if got := deprecationWarnings(warns); len(got) != 0 {
		t.Errorf("the generated config sets a deprecated setting: %v", got)
	}
	if got := unknownWarnings(warns); len(got) != 0 {
		t.Errorf("the generated config sets a setting Config does not read: %v", got)
	}
	// A deprecated key's name may live on in a current setting
	// (verify_certificates, now in tls tables); then only its old full path
	// is looked for.
	current := map[string]bool{}
	md, err := toml.Decode(uncommentedDefaultConfig(), DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range md.Keys() {
		current[k[len(k)-1]] = true
	}
	for _, s := range DeprecatedSettings {
		needle := s.Key[strings.LastIndex(s.Key, ".")+1:]
		if current[needle] {
			needle = s.Key
			if !strings.Contains(needle, ".") {
				needle = "[" + needle + "]"
			}
		}
		if strings.Contains(content, needle) {
			t.Errorf("the generated config mentions %s", s.Key)
		}
	}
	if strings.Contains(strings.ToLower(content), "deprecated") {
		t.Error("the generated config has a deprecated-settings section or note")
	}
}

var versionRE = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)

func parseVersion(t *testing.T, v string) [3]int {
	t.Helper()
	m := versionRE.FindStringSubmatch(v)
	if m == nil {
		t.Fatalf("version %q is not MAJOR.MINOR.PATCH", v)
	}
	var out [3]int
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out
}

func versionLess(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

func TestDeprecated_EntriesWellFormed(t *testing.T) {
	withExampleDeprecated(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "version", "version_base.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// version_base.txt holds the last release; the release workflow bumps it.
	// A setting deprecated for the coming release is newer, so the bound is
	// the next major release: past it is a typo.
	base := strings.TrimSpace(string(raw))
	current := parseVersion(t, base)
	limit := [3]int{current[0] + 1, 0, 0}
	seen := map[string]bool{}
	for _, s := range DeprecatedSettings {
		if seen[s.Key] {
			t.Errorf("%s listed twice", s.Key)
		}
		seen[s.Key] = true
		if s.Key == "" || s.Reason == "" {
			t.Errorf("%q: Key and Reason must be set", s.Key)
		}
		if versionLess(limit, parseVersion(t, s.Version)) {
			t.Errorf("%s: deprecated in v%s, past the next release after v%s", s.Key, s.Version, base)
		}
	}
}

func TestDeprecated_DocsTableMatches(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range DeprecatedSettings {
		row := fmt.Sprintf("| `%s` | v%s | %s |", s.Key, s.Version, s.Reason)
		if !strings.Contains(string(doc), row) {
			t.Errorf("docs/configuration.md Deprecated Settings has no row %q", row)
		}
	}
}
