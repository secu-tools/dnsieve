// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package tlspolicy turns the profile-based TLS settings of the config file
// into crypto/tls parameters. Upstream clients and downstream listeners share
// it, so both directions accept the same names and enforce the same rules.
package tlspolicy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Profile names.
const (
	ProfilePQC    = "pqc"
	ProfileModern = "modern"
	ProfileLegacy = "legacy"
	ProfileAll    = "all"

	// DefaultProfile applies to upstream connections when no profile is set:
	// TLS 1.3 only, which the public resolvers all support.
	DefaultProfile = ProfileModern
	// DefaultListenerProfile applies to the DoT and DoH listeners: TLS 1.2
	// as well, since many clients still lack TLS 1.3 (RFC 9325 s3.1.1:
	// implementations MUST support TLS 1.2).
	DefaultListenerProfile = ProfileLegacy
)

// Profiles lists the profile names, strictest first.
var Profiles = []string{ProfilePQC, ProfileModern, ProfileLegacy, ProfileAll}

// Settings is one TLS policy as written in the config file. Profile picks
// the base; each other field, when set, replaces that part of the profile.
type Settings struct {
	Profile      string   `toml:"profile,omitempty"`
	MinVersion   string   `toml:"min_version,omitempty"`
	MaxVersion   string   `toml:"max_version,omitempty"`
	KeyExchange  []string `toml:"key_exchange,omitempty"`
	CipherSuites []string `toml:"cipher_suites,omitempty"`
}

// Inherit returns s with every field it leaves unset taken from base, the
// way a more specific tls table overrides a general one key by key. A list
// set to empty counts as set, so Compile still reports it.
func (s Settings) Inherit(base Settings) Settings {
	if s.Profile == "" {
		s.Profile = base.Profile
	}
	if s.MinVersion == "" {
		s.MinVersion = base.MinVersion
	}
	if s.MaxVersion == "" {
		s.MaxVersion = base.MaxVersion
	}
	if s.KeyExchange == nil {
		s.KeyExchange = base.KeyExchange
	}
	if s.CipherSuites == nil {
		s.CipherSuites = base.CipherSuites
	}
	return s
}

// Policy is a compiled Settings.
type Policy struct {
	Profile    string
	MinVersion uint16
	MaxVersion uint16
	// KeyExchange lists the allowed key exchange groups. Go picks among them
	// by its own preference order, post-quantum hybrids first.
	KeyExchange []tls.CurveID
	// CipherSuites lists the allowed TLS 1.0-1.2 cipher suites. TLS 1.3
	// suites are not configurable in Go: all three are AEAD and always on.
	CipherSuites []uint16
}

var versions = []struct {
	name string
	id   uint16
}{
	{"1.0", tls.VersionTLS10},
	{"1.1", tls.VersionTLS11},
	{"1.2", tls.VersionTLS12},
	{"1.3", tls.VersionTLS13},
}

type group struct {
	name string
	id   tls.CurveID
}

// groups lists every key exchange group Go supports, by config name.
var groups = []group{
	{"X25519MLKEM768", tls.X25519MLKEM768},
	{"SecP256r1MLKEM768", tls.SecP256r1MLKEM768},
	{"SecP384r1MLKEM1024", tls.SecP384r1MLKEM1024},
	{"X25519", tls.X25519},
	{"P-256", tls.CurveP256},
	{"P-384", tls.CurveP384},
	{"P-521", tls.CurveP521},
}

var (
	pqGroups     = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	modernGroups = append(slices.Clone(pqGroups), tls.X25519, tls.CurveP256, tls.CurveP384)
	allGroups    = append(slices.Clone(modernGroups), tls.CurveP521)

	// legacySuites are the TLS 1.2 suites with forward secrecy (ECDHE) and an
	// AEAD cipher. Every other TLS 1.0-1.2 suite counts as weak.
	legacySuites = []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}

	// http2Suites are the suites RFC 9113 Section 9.2.2 requires an HTTP/2
	// server running TLS 1.2 to support; Go's server needs one of them.
	http2Suites = []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	}
)

// allSuites returns every TLS 1.0-1.2 cipher suite Go implements.
func allSuites() []uint16 {
	var out []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, cs := range list {
			if slices.ContainsFunc(cs.SupportedVersions, func(v uint16) bool { return v <= tls.VersionTLS12 }) {
				out = append(out, cs.ID)
			}
		}
	}
	return out
}

// profile returns the base policy for a profile name.
func profile(name string) (*Policy, bool) {
	switch name {
	case ProfilePQC:
		return &Policy{Profile: name, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, KeyExchange: pqGroups}, true
	case ProfileModern:
		return &Policy{Profile: name, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, KeyExchange: modernGroups}, true
	case ProfileLegacy:
		return &Policy{Profile: name, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, KeyExchange: modernGroups, CipherSuites: legacySuites}, true
	case ProfileAll:
		return &Policy{Profile: name, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13, KeyExchange: allGroups, CipherSuites: allSuites()}, true
	}
	return nil, false
}

// ProfileName normalises a configured profile name: trimmed, lower case,
// and DefaultProfile when empty.
func ProfileName(s string) string {
	if name := strings.ToLower(strings.TrimSpace(s)); name != "" {
		return name
	}
	return DefaultProfile
}

// Default returns the policy used when nothing is configured.
func Default() *Policy {
	p, _ := profile(DefaultProfile)
	return p.clone()
}

// Compile checks s and returns its policy. Every problem is reported: errors
// (joined) make the settings unusable, warnings point at settings that have
// no effect.
func Compile(s Settings) (*Policy, []string, error) {
	name := ProfileName(s.Profile)
	base, ok := profile(name)
	if !ok {
		return nil, nil, fmt.Errorf("profile %s is invalid, must be one of: %s", quote(s.Profile), strings.Join(Profiles, ", "))
	}
	p := base.clone()
	if err := p.override(s, name == ProfileAll); err != nil {
		return nil, nil, err
	}
	warnings, errs := p.check(s, name)
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	return p, warnings, nil
}

// override replaces the parts of p that s sets. all allows the options only
// the "all" profile may use.
func (p *Policy) override(s Settings, all bool) error {
	var errs []error
	if s.MinVersion != "" {
		v, err := parseVersion("min_version", s.MinVersion, all)
		errs = append(errs, err)
		if err == nil {
			p.MinVersion = v
		}
	}
	if s.MaxVersion != "" {
		v, err := parseVersion("max_version", s.MaxVersion, all)
		errs = append(errs, err)
		if err == nil {
			p.MaxVersion = v
		}
	}
	if s.KeyExchange != nil {
		ids, err := parseGroups(s.KeyExchange)
		errs = append(errs, err)
		if err == nil {
			p.KeyExchange = ids
		}
	}
	if s.CipherSuites != nil {
		ids, err := parseSuites(s.CipherSuites, all)
		errs = append(errs, err)
		if err == nil {
			p.CipherSuites = ids
		}
	}
	return errors.Join(errs...)
}

// check reports the settings of p that cannot work together (errors) and
// those of s that have no effect (warnings). name is the profile.
func (p *Policy) check(s Settings, name string) (warnings []string, errs []error) {
	switch {
	case p.MinVersion <= p.MaxVersion:
	case s.MinVersion == "":
		errs = append(errs, fmt.Errorf("max_version %s is below profile %q, which needs TLS %s", versionName(p.MaxVersion), name, versionName(p.MinVersion)))
	default:
		errs = append(errs, fmt.Errorf("min_version %s is above max_version %s", versionName(p.MinVersion), versionName(p.MaxVersion)))
	}
	if p.MinVersion <= tls.VersionTLS12 && p.MinVersion <= p.MaxVersion {
		low := versionName(p.MinVersion)
		if len(p.CipherSuites) == 0 {
			errs = append(errs, fmt.Errorf("TLS %s needs cipher_suites; set them or use profile = %q", low, ProfileLegacy))
		}
		if !slices.ContainsFunc(p.KeyExchange, func(id tls.CurveID) bool { return !isPQ(id) }) {
			errs = append(errs, fmt.Errorf("TLS %s needs a classical key_exchange group: %s", low, strings.Join(classicalGroupNames(), ", ")))
		}
	} else if s.CipherSuites != nil && p.MinVersion == tls.VersionTLS13 {
		warnings = append(warnings, "cipher_suites has no effect with TLS 1.3 only")
	}
	if p.MaxVersion < tls.VersionTLS13 && s.KeyExchange != nil && slices.ContainsFunc(p.KeyExchange, isPQ) {
		warnings = append(warnings, "post-quantum key_exchange groups have no effect below TLS 1.3")
	}
	return warnings, errs
}

func (p *Policy) clone() *Policy {
	c := *p
	c.KeyExchange = slices.Clone(p.KeyExchange)
	c.CipherSuites = slices.Clone(p.CipherSuites)
	return &c
}

// Apply sets the policy's versions, key exchange groups and cipher suites on
// cfg. Call it before cfg is used.
func (p *Policy) Apply(cfg *tls.Config) {
	cfg.MinVersion = p.MinVersion
	cfg.MaxVersion = p.MaxVersion
	cfg.CurvePreferences = slices.Clone(p.KeyExchange)
	cfg.CipherSuites = slices.Clone(p.CipherSuites)
}

// Insecure reports whether the policy is the "all" profile, the only one
// that can allow weak options.
func (p *Policy) Insecure() bool { return p.Profile == ProfileAll }

// allowsTLS12 reports whether TLS 1.2 or lower can be negotiated, which is
// when the cipher suite list matters.
func (p *Policy) allowsTLS12() bool { return p.MinVersion <= tls.VersionTLS12 }

// CheckHTTP2 reports a policy an HTTP/2 server cannot run: with TLS 1.2 on,
// RFC 9113 Section 9.2.2 requires an ECDHE AES-128-GCM suite, and Go's
// server refuses to start without one.
func (p *Policy) CheckHTTP2() error {
	if !p.allowsTLS12() || slices.ContainsFunc(p.CipherSuites, func(id uint16) bool { return slices.Contains(http2Suites, id) }) {
		return nil
	}
	return errors.New("HTTP/2 with TLS 1.2 needs TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 or TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 in cipher_suites, or min_version = \"1.3\"")
}

// CheckCertificate reports a server policy that leaves TLS 1.2 clients no
// usable cipher suite for the certificate's key type. TLS 1.3 suites work
// with any key, so a TLS 1.3-only policy always passes.
func (p *Policy) CheckCertificate(cert tls.Certificate) error {
	if !p.allowsTLS12() {
		return nil
	}
	leaf := cert.Leaf
	if leaf == nil {
		if len(cert.Certificate) == 0 {
			return errors.New("certificate is empty")
		}
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return fmt.Errorf("parse certificate: %w", err)
		}
	}
	var keyType, want string
	var fits func(name string) bool
	switch leaf.PublicKey.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
		keyType, want = "ECDSA or Ed25519", "TLS_ECDHE_ECDSA_*"
		fits = func(name string) bool { return strings.HasPrefix(name, "TLS_ECDHE_ECDSA_") }
	case *rsa.PublicKey:
		keyType, want = "RSA", "TLS_ECDHE_RSA_*"
		fits = func(name string) bool {
			return strings.HasPrefix(name, "TLS_ECDHE_RSA_") || strings.HasPrefix(name, "TLS_RSA_")
		}
	default:
		return nil
	}
	for _, id := range p.CipherSuites {
		if fits(tls.CipherSuiteName(id)) {
			return nil
		}
	}
	return fmt.Errorf("no allowed TLS 1.2 cipher suite works with an %s certificate; add a %s suite or set min_version = \"1.3\"", keyType, want)
}

// Describe summarises a negotiated connection, e.g.
// "v1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256". Callers label it as TLS.
func Describe(cs tls.ConnectionState) string {
	version := tls.VersionName(cs.Version)
	if v, ok := strings.CutPrefix(version, "TLS "); ok {
		version = "v" + v
	}
	parts := []string{version}
	if cs.CurveID != 0 {
		parts = append(parts, GroupName(cs.CurveID))
	}
	return strings.Join(append(parts, tls.CipherSuiteName(cs.CipherSuite)), ", ")
}

// Weak describes a weak negotiated connection, or returns "" when it is not
// weak: a version below TLS 1.2, or a TLS 1.2 suite outside the legacy
// profile's, which lacks forward secrecy or an AEAD cipher. Only the "all"
// profile allows either. TLS 1.3 suites are all strong.
func Weak(cs tls.ConnectionState) string {
	switch {
	case cs.Version < tls.VersionTLS12:
		return Describe(cs)
	case cs.Version == tls.VersionTLS12 && !slices.Contains(legacySuites, cs.CipherSuite):
		return Describe(cs) + " (no FS or AEAD)"
	}
	return ""
}

// GroupName returns the config name of a key exchange group.
func GroupName(id tls.CurveID) string {
	for _, g := range groups {
		if g.id == id {
			return g.name
		}
	}
	return id.String()
}

func isPQ(id tls.CurveID) bool { return slices.Contains(pqGroups, id) }

func versionName(v uint16) string {
	for _, x := range versions {
		if x.id == v {
			return x.name
		}
	}
	return fmt.Sprintf("0x%04x", v)
}

func parseVersion(key, s string, all bool) (uint16, error) {
	v := strings.TrimSpace(s)
	for _, x := range versions {
		if x.name == v {
			if x.id < tls.VersionTLS12 && !all {
				return 0, fmt.Errorf("%s %s needs profile = %q", key, quote(s), ProfileAll)
			}
			return x.id, nil
		}
	}
	return 0, fmt.Errorf("%s %s is invalid, must be one of: 1.0, 1.1, 1.2, 1.3", key, quote(s))
}

func parseGroups(names []string) ([]tls.CurveID, error) {
	if len(names) == 0 {
		return nil, errors.New("key_exchange is empty")
	}
	var out []tls.CurveID
	var errs []error
	for _, n := range names {
		i := slices.IndexFunc(groups, func(g group) bool { return strings.EqualFold(g.name, strings.TrimSpace(n)) })
		if i < 0 {
			errs = append(errs, fmt.Errorf("key_exchange %s is unknown, must be one of: %s", quote(n), strings.Join(GroupNames(), ", ")))
			continue
		}
		if !slices.Contains(out, groups[i].id) {
			out = append(out, groups[i].id)
		}
	}
	return out, errors.Join(errs...)
}

// classicalGroupNames lists the key exchange groups TLS 1.2 can use.
func classicalGroupNames() []string {
	var out []string
	for _, g := range groups {
		if !isPQ(g.id) {
			out = append(out, g.name)
		}
	}
	return out
}

// GroupNames lists the key exchange group names the config accepts.
func GroupNames() []string {
	out := make([]string, len(groups))
	for i, g := range groups {
		out[i] = g.name
	}
	return out
}

func parseSuites(names []string, all bool) ([]uint16, error) {
	if len(names) == 0 {
		return nil, errors.New("cipher_suites is empty")
	}
	known := allSuites()
	var out []uint16
	var errs []error
	for _, n := range names {
		name := strings.ToUpper(strings.TrimSpace(n))
		id, ok := suiteID(name)
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("cipher_suites %s is unknown", quote(n)))
		case !slices.Contains(known, id):
			errs = append(errs, fmt.Errorf("cipher_suites %s is a TLS 1.3 suite, which is always on", quote(n)))
		case !all && !slices.Contains(legacySuites, id):
			errs = append(errs, fmt.Errorf("cipher_suites %s needs profile = %q", quote(n), ProfileAll))
		case !slices.Contains(out, id):
			out = append(out, id)
		}
	}
	return out, errors.Join(errs...)
}

func suiteID(name string) (uint16, bool) {
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, cs := range list {
			if cs.Name == name {
				return cs.ID, true
			}
		}
	}
	return 0, false
}

// maxQuoted is the most of a config value an error message repeats.
const maxQuoted = 100

// quote quotes a config value for an error message, cut short if it is
// long, so a garbage value does not flood the log.
func quote(s string) string {
	if len(s) <= maxQuoted {
		return strconv.Quote(s)
	}
	cut := maxQuoted
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.Quote(s[:cut]) + fmt.Sprintf("... (%d bytes)", len(s))
}

// ParseFingerprint parses a certificate SHA-256 fingerprint: 64 hex digits,
// optionally in colon-separated pairs as "openssl x509 -fingerprint -sha256"
// prints them. Case is ignored.
func ParseFingerprint(s string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	bad := fmt.Errorf("%s is not a SHA-256 fingerprint (64 hex digits, colons optional)", quote(s))
	h := strings.TrimSpace(s)
	if strings.Contains(h, ":") {
		pairs := strings.Split(h, ":")
		if len(pairs) != sha256.Size {
			return sum, bad
		}
		for _, p := range pairs {
			if len(p) != 2 {
				return sum, bad
			}
		}
		h = strings.Join(pairs, "")
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return sum, bad
	}
	copy(sum[:], b)
	return sum, nil
}

// Fingerprint formats a SHA-256 the way openssl prints it, AB:CD:..., which
// ParseFingerprint accepts.
func Fingerprint(sum [sha256.Size]byte) string {
	const digits = "0123456789ABCDEF"
	b := make([]byte, 0, 3*len(sum)-1)
	for i, x := range sum {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, digits[x>>4], digits[x&0x0f])
	}
	return string(b)
}
