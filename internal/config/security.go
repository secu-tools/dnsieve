// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/url"
	"os"
	"runtime"
)

// Defaults of the abuse limits. They are sized for a large deployment (a
// server farm or an enterprise resolver tier): ordinary traffic never
// reaches them, and they only stop one source, or a flood, from taking
// every resource.
const (
	// defaultMaxConnections is the most client connections the TCP, DoT and
	// DoH listeners hold open together. It is lowered at runtime to fit the
	// process file-descriptor limit (see server.fdConnectionBudget).
	defaultMaxConnections = 65536
	// defaultMaxConnectionsPerIP is the most client connections one source
	// address holds open. Generous, since a NAT gateway or a downstream
	// forwarder carries many users on one address.
	defaultMaxConnectionsPerIP = 4096
	// defaultMaxLookupsPerClient is a quarter of the default
	// max_concurrent_lookups.
	defaultMaxLookupsPerClient = defaultMaxConcurrentLookups / 4
	// defaultMaxEntryBytes caps one cached answer. Ordinary answers are a
	// few hundred bytes and DNSSEC-signed ones a few KB.
	defaultMaxEntryBytes = 16384
	// defaultMaxEntries is cache.max_entries when it is unset.
	defaultMaxEntries = 10000
)

// AutoBytesPerEntry is the average answer size cache.max_bytes = 0 budgets
// for: the cache may then hold max_entries x AutoBytesPerEntry bytes of
// answers (40 MB at the default 10000 entries), far above the few hundred
// bytes a typical answer takes.
const AutoBytesPerEntry = 4096

// LookupFairnessThreshold is the share of max_concurrent_lookups, in
// percent, above which max_lookups_per_client applies. Below it any client
// may start lookups freely, so ordinary traffic never meets the share.
const LookupFairnessThreshold = 75

// DownstreamLimits caps the client connections the stream listeners (plain
// TCP, DoT and DoH) hold open. 0 means no limit.
type DownstreamLimits struct {
	MaxConnections      int `toml:"max_connections"`
	MaxConnectionsPerIP int `toml:"max_connections_per_ip"`
}

// AccessControlConfig lists the client addresses DNSieve serves. A query
// from any other address is dropped (UDP) or its connection closed at
// accept (TCP, DoT, DoH), so DNSieve does not act as an open resolver.
type AccessControlConfig struct {
	Allow []string `toml:"allow"`
}

// DefaultAccessControlAllow returns the default allow list: loopback, the
// private ranges (RFC 1918, IPv6 ULA) and link-local. A fresh slice per
// call.
func DefaultAccessControlAllow() []string {
	return []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
}

// EffectiveMaxBytes is cache.max_bytes with 0 resolved to its automatic
// value.
func (c CacheConfig) EffectiveMaxBytes() int64 {
	if c.MaxBytes > 0 {
		return c.MaxBytes
	}
	entries := c.MaxEntries
	if entries <= 0 {
		entries = defaultMaxEntries
	}
	return int64(entries) * AutoBytesPerEntry
}

// validateAccessControl checks [access_control], the downstream connection
// limits, the lookup share and the DoH CORS origins.
func (c *Config) validateAccessControl() (warnings []string, errors []string) {
	if len(c.AccessControl.Allow) == 0 {
		errors = append(errors, `access_control.allow is empty, so every client would be refused; `+
			`list the client networks, or use ["0.0.0.0/0", "::/0"] to serve everyone`)
	} else if allow, err := ParsePrefixList(c.AccessControl.Allow); err != nil {
		errors = append(errors, fmt.Sprintf("access_control.allow: %v", err))
	} else if allow.CoversAFamily() {
		warnings = append(warnings, "access_control.allow admits every address: if a listener is reachable "+
			"from the internet, DNSieve is an open resolver; prefer a firewall plus a narrower allow list")
	}

	l := c.Downstream.Limits
	if l.MaxConnections < 0 {
		errors = append(errors, fmt.Sprintf("downstream.limits max_connections=%d is invalid, must be >= 0 (0 = no limit)", l.MaxConnections))
	}
	if l.MaxConnectionsPerIP < 0 {
		errors = append(errors, fmt.Sprintf("downstream.limits max_connections_per_ip=%d is invalid, must be >= 0 (0 = no limit)", l.MaxConnectionsPerIP))
	}
	if l.MaxConnections > 0 && l.MaxConnectionsPerIP > l.MaxConnections {
		warnings = append(warnings, fmt.Sprintf("downstream.limits max_connections_per_ip=%d is above max_connections=%d and has no effect",
			l.MaxConnectionsPerIP, l.MaxConnections))
	}

	u := c.UpstreamSettings
	if u.MaxLookupsPerClient < 0 {
		errors = append(errors, fmt.Sprintf("upstream_settings max_lookups_per_client=%d is invalid, must be >= 0 (0 = no per-client share)", u.MaxLookupsPerClient))
	}
	if _, err := ParsePrefixList(u.LookupQuotaExempt); err != nil {
		errors = append(errors, fmt.Sprintf("upstream_settings.lookup_quota_exempt: %v", err))
	}

	for _, o := range c.Downstream.DoH.CORSAllowOrigins {
		if o == "*" {
			warnings = append(warnings, `downstream.doh.cors_allow_origins contains "*": a script on any web page `+
				`a client visits can read DoH answers from this server`)
			continue
		}
		if !validOrigin(o) {
			errors = append(errors, fmt.Sprintf("downstream.doh.cors_allow_origins: %q is not an origin (scheme://host[:port])", o))
		}
	}

	if c.Cache.MaxEntryBytes < 0 {
		errors = append(errors, fmt.Sprintf("cache max_entry_bytes=%d is invalid, must be >= 0 (0 = no cap)", c.Cache.MaxEntryBytes))
	}
	if c.Cache.MaxBytes < 0 {
		errors = append(errors, fmt.Sprintf("cache max_bytes=%d is invalid, must be >= 0 (0 = automatic)", c.Cache.MaxBytes))
	}
	return warnings, errors
}

// validOrigin reports whether o is a serialized web origin: an http or https
// scheme and a host, with no path, query or fragment.
func validOrigin(o string) bool {
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	return u.Path == "" && u.RawQuery == "" && u.Fragment == "" && u.User == nil
}

// validatePermissions warns when a private key sits in a file other local
// users can read: the config file holding key_base64, or key_file itself.
func (c *Config) validatePermissions() (warnings []string, errors []string) {
	if runtime.GOOS == "windows" {
		return nil, nil // permission bits do not describe Windows ACLs
	}
	t := c.Downstream.TLS
	if t.KeyBase64 != "" && c.path != "" && worldReadable(c.path) {
		warnings = append(warnings, fmt.Sprintf("%s holds downstream.tls.key_base64 (a private key) and other users can read it; run: chmod 600 %s", c.path, c.path))
	}
	if t.KeyFile != "" && worldReadable(t.KeyFile) {
		warnings = append(warnings, fmt.Sprintf("TLS key file %s can be read by other users; run: chmod 600 %s", t.KeyFile, t.KeyFile))
	}
	return warnings, nil
}

// worldReadable reports whether users other than the owner and group may
// read path. A file that cannot be inspected is not reported.
func worldReadable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return fi.Mode().Perm()&0o004 != 0
}
