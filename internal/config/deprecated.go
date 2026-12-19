// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import "github.com/BurntSushi/toml"

// DeprecatedSetting is a setting DNSieve no longer reads (Config has no field
// for it). A config file that sets one gets a "Deprecated setting" warning
// instead of an "Unknown setting" one. docs/configuration.md lists them; a
// test keeps the two in step.
type DeprecatedSetting struct {
	// Key is the setting's dotted TOML path, e.g. "tcp_keepalive.upstream_timeout_sec",
	// or a whole table's, e.g. "tls". Keys in an array of tables omit the
	// index: "upstream.verify_certificates".
	Key string
	// Reason says briefly why it is deprecated.
	Reason string
	// Version is the release it was deprecated in.
	Version string
}

// DeprecatedSettings lists every deprecated setting, oldest first.
var DeprecatedSettings = []DeprecatedSetting{
	{
		Key:     "tcp_keepalive.upstream_timeout_sec",
		Reason:  "upstreams no longer get a keepalive timeout",
		Version: "1.3.0",
	},
	{
		Key:     "upstream_settings.verify_certificates",
		Reason:  "moved to upstream_settings.tls",
		Version: "1.3.0",
	},
	{
		Key:     "upstream.verify_certificates",
		Reason:  "moved to the upstream's tls",
		Version: "1.3.0",
	},
	{
		Key:     "tls",
		Reason:  "moved to downstream.tls",
		Version: "1.3.0",
	},
	{
		Key:     "upstream_settings.min_wait_ms",
		Reason:  "a block now ends the wait whenever it arrives; timeout_ms alone bounds it",
		Version: "1.4.0",
	},
}

// warning is the startup warning for a config file that sets s.
func (s DeprecatedSetting) warning() string {
	return "Deprecated setting: " + s.Key
}

// deprecatedKeysSet returns the deprecated settings a config file sets,
// from the keys the decoder left undecoded: Config has no field for a
// deprecated setting, so one that is set is always among them. This also
// finds keys in arrays of tables, such as [[upstream]], which the metadata's
// IsDefined does not.
func deprecatedKeysSet(undecoded []toml.Key) []DeprecatedSetting {
	set := map[string]bool{}
	for _, k := range undecoded {
		set[k.String()] = true
	}
	var found []DeprecatedSetting
	for _, s := range DeprecatedSettings {
		if set[s.Key] {
			found = append(found, s)
		}
	}
	return found
}
