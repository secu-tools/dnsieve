// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package tlspolicy

import (
	"crypto/tls"
	"slices"
	"strings"
	"testing"
)

func mustCompile(t *testing.T, s Settings) *Policy {
	t.Helper()
	p, _, err := Compile(s)
	if err != nil {
		t.Fatalf("Compile(%+v): %v", s, err)
	}
	return p
}

func TestCompile_Profiles(t *testing.T) {
	tests := []struct {
		profile  string
		min, max uint16
		groups   []tls.CurveID
		suites   int // -1: every TLS 1.0-1.2 suite Go has
	}{
		{"pqc", tls.VersionTLS13, tls.VersionTLS13, pqGroups, 0},
		{"modern", tls.VersionTLS13, tls.VersionTLS13, modernGroups, 0},
		{"legacy", tls.VersionTLS12, tls.VersionTLS13, modernGroups, len(legacySuites)},
		{"all", tls.VersionTLS10, tls.VersionTLS13, allGroups, -1},
	}
	for _, tt := range tests {
		t.Run(tt.profile, func(t *testing.T) {
			p := mustCompile(t, Settings{Profile: tt.profile})
			if p.Profile != tt.profile || p.MinVersion != tt.min || p.MaxVersion != tt.max {
				t.Errorf("got %s %x-%x", p.Profile, p.MinVersion, p.MaxVersion)
			}
			if !slices.Equal(p.KeyExchange, tt.groups) {
				t.Errorf("KeyExchange=%v, want %v", p.KeyExchange, tt.groups)
			}
			want := tt.suites
			if want < 0 {
				want = len(allSuites())
			}
			if len(p.CipherSuites) != want {
				t.Errorf("%d cipher suites, want %d", len(p.CipherSuites), want)
			}
			if p.Insecure() != (tt.profile == ProfileAll) {
				t.Errorf("Insecure()=%v", p.Insecure())
			}
		})
	}
}

func TestCompile_DefaultIsModern(t *testing.T) {
	for _, s := range []Settings{{}, {Profile: "  "}} {
		if p := mustCompile(t, s); p.Profile != ProfileModern {
			t.Errorf("Compile(%+v).Profile=%q, want modern", s, p.Profile)
		}
	}
	if p := Default(); p.Profile != ProfileModern || p.MinVersion != tls.VersionTLS13 {
		t.Errorf("Default()=%+v", p)
	}
}

func TestCompile_NamesAreCaseInsensitive(t *testing.T) {
	p := mustCompile(t, Settings{
		Profile:      " Legacy ",
		KeyExchange:  []string{"x25519mlkem768", "p-256"},
		CipherSuites: []string{"tls_ecdhe_rsa_with_aes_128_gcm_sha256"},
	})
	if !slices.Equal(p.KeyExchange, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}) {
		t.Errorf("KeyExchange=%v", p.KeyExchange)
	}
	if !slices.Equal(p.CipherSuites, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}) {
		t.Errorf("CipherSuites=%v", p.CipherSuites)
	}
}

func TestCompile_OverridesReplaceTheProfile(t *testing.T) {
	p := mustCompile(t, Settings{Profile: "modern", MinVersion: "1.2", KeyExchange: []string{"X25519", "X25519"}, CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}})
	if p.MinVersion != tls.VersionTLS12 || p.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions %x-%x", p.MinVersion, p.MaxVersion)
	}
	if !slices.Equal(p.KeyExchange, []tls.CurveID{tls.X25519}) {
		t.Errorf("KeyExchange=%v (duplicates must be dropped)", p.KeyExchange)
	}
	if len(p.CipherSuites) != 1 {
		t.Errorf("CipherSuites=%v", p.CipherSuites)
	}
}

// Compiling never hands out a profile's own slices.
func TestCompile_DoesNotShareProfileSlices(t *testing.T) {
	p := mustCompile(t, Settings{Profile: "legacy"})
	p.KeyExchange[0] = 0
	p.CipherSuites[0] = 0
	q := mustCompile(t, Settings{Profile: "legacy"})
	if q.KeyExchange[0] == 0 || q.CipherSuites[0] == 0 {
		t.Error("a compiled policy shares its slices with the profile table")
	}
}

func TestCompile_WeakOptionsNeedProfileAll(t *testing.T) {
	weak := []Settings{
		{MinVersion: "1.0"},
		{MinVersion: "1.1"},
		{Profile: "legacy", MaxVersion: "1.1"},
		{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}},
		{Profile: "legacy", CipherSuites: []string{"TLS_RSA_WITH_AES_128_GCM_SHA256"}},
		{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"}},
		{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_RC4_128_SHA"}},
		{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"}},
	}
	for _, s := range weak {
		_, _, err := Compile(s)
		if err == nil || !strings.Contains(err.Error(), `needs profile = "all"`) {
			t.Errorf("Compile(%+v) err=%v, want needs profile = \"all\"", s, err)
		}
		s.Profile = "all"
		if _, _, err := Compile(s); err != nil {
			t.Errorf("with profile all, Compile(%+v): %v", s, err)
		}
	}
}

// Each error is checked in full, so a change to a message is deliberate.
func TestCompile_Errors(t *testing.T) {
	classical := "X25519, P-256, P-384, P-521"
	tests := []struct {
		name string
		s    Settings
		want string
	}{
		{"unknown profile", Settings{Profile: "strict"}, `profile "strict" is invalid, must be one of: pqc, modern, legacy, all`},
		{"bad min_version", Settings{MinVersion: "1.4"}, `min_version "1.4" is invalid, must be one of: 1.0, 1.1, 1.2, 1.3`},
		{"bad max_version", Settings{MaxVersion: "TLS1.3"}, `max_version "TLS1.3" is invalid, must be one of: 1.0, 1.1, 1.2, 1.3`},
		{"weak version", Settings{Profile: "legacy", MinVersion: "1.0"}, `min_version "1.0" needs profile = "all"`},
		{"min above max", Settings{Profile: "all", MinVersion: "1.2", MaxVersion: "1.0"}, "min_version 1.2 is above max_version 1.0"},
		{"max below the profile", Settings{Profile: "pqc", MaxVersion: "1.2"}, `max_version 1.2 is below profile "pqc", which needs TLS 1.3`},
		{"max below modern", Settings{MaxVersion: "1.2"}, `max_version 1.2 is below profile "modern", which needs TLS 1.3`},
		{"unknown group", Settings{KeyExchange: []string{"X448"}}, `key_exchange "X448" is unknown, must be one of: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521`},
		{"empty groups", Settings{KeyExchange: []string{}}, "key_exchange is empty"},
		{"unknown suite", Settings{Profile: "legacy", CipherSuites: []string{"TLS_FOO"}}, `cipher_suites "TLS_FOO" is unknown`},
		{"tls 1.3 suite", Settings{Profile: "legacy", CipherSuites: []string{"TLS_AES_128_GCM_SHA256"}}, `cipher_suites "TLS_AES_128_GCM_SHA256" is a TLS 1.3 suite, which is always on`},
		{"weak suite", Settings{Profile: "legacy", CipherSuites: []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}}, `cipher_suites "TLS_RSA_WITH_AES_128_CBC_SHA" needs profile = "all"`},
		{"empty suites", Settings{Profile: "legacy", CipherSuites: []string{}}, "cipher_suites is empty"},
		{"pq groups only with tls 1.2", Settings{Profile: "pqc", MinVersion: "1.2"},
			`TLS 1.2 needs cipher_suites; set them or use profile = "legacy"` + "\n" + "TLS 1.2 needs a classical key_exchange group: " + classical},
		{"tls 1.2 only with pq groups", Settings{Profile: "legacy", MaxVersion: "1.2", KeyExchange: []string{"X25519MLKEM768"}},
			"TLS 1.2 needs a classical key_exchange group: " + classical},
		{"tls 1.2 without suites", Settings{Profile: "modern", MinVersion: "1.2"}, `TLS 1.2 needs cipher_suites; set them or use profile = "legacy"`},
		{"every problem reported", Settings{MinVersion: "9", KeyExchange: []string{"nope"}},
			`min_version "9" is invalid, must be one of: 1.0, 1.1, 1.2, 1.3` + "\n" + `key_exchange "nope" is unknown, must be one of: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, w, err := Compile(tt.s)
			if err == nil {
				t.Fatalf("want an error, got %+v", p)
			}
			if err.Error() != tt.want {
				t.Errorf("error\n%s\nwant\n%s", err, tt.want)
			}
			if p != nil || w != nil {
				t.Errorf("a failed Compile returned %+v, %v", p, w)
			}
		})
	}
}

func TestCompile_Warnings(t *testing.T) {
	tests := []struct {
		s    Settings
		want []string
	}{
		{Settings{Profile: "modern", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}, []string{"cipher_suites has no effect with TLS 1.3 only"}},
		{Settings{Profile: "legacy", MinVersion: "1.3", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}, []string{"cipher_suites has no effect with TLS 1.3 only"}},
		{Settings{Profile: "legacy", MaxVersion: "1.2", KeyExchange: []string{"X25519MLKEM768", "X25519"}}, []string{"post-quantum key_exchange groups have no effect below TLS 1.3"}},
		// The profile's own groups never warn, even capped at TLS 1.2.
		{Settings{Profile: "legacy", MaxVersion: "1.2"}, nil},
		{Settings{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}, nil},
	}
	for _, tt := range tests {
		_, w, err := Compile(tt.s)
		if err != nil || !slices.Equal(w, tt.want) {
			t.Errorf("Compile(%+v): warnings=%q err=%v, want %q", tt.s, w, err, tt.want)
		}
	}
	for _, name := range Profiles {
		if _, w, _ := Compile(Settings{Profile: name}); len(w) != 0 {
			t.Errorf("profile %s alone warns: %v", name, w)
		}
	}
}

// A long value is cut short in an error, so a garbage config cannot flood
// the log.
func TestCompile_LongValuesAreCut(t *testing.T) {
	long := strings.Repeat("Z", 100000)
	for _, s := range []Settings{
		{Profile: long},
		{MinVersion: long},
		{KeyExchange: []string{long}},
		{Profile: "legacy", CipherSuites: []string{long}},
	} {
		_, _, err := Compile(s)
		if err == nil || len(err.Error()) > 400 || !strings.Contains(err.Error(), "... (100000 bytes)") {
			t.Errorf("error of %d bytes: %.200q", len(err.Error()), err)
		}
	}
	// A multi-byte character is not split.
	got := quote(strings.Repeat("a", maxQuoted-1) + "\u00e9" + strings.Repeat("b", 10))
	if !strings.HasPrefix(got, `"`+strings.Repeat("a", maxQuoted-1)+`"...`) {
		t.Errorf("quote cut inside a character: %q", got)
	}
	if got := quote("short"); got != `"short"` {
		t.Errorf("quote(short) = %s", got)
	}
}

func TestParseFingerprint(t *testing.T) {
	want := [32]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	colon := Fingerprint(want)
	plain := strings.ReplaceAll(colon, ":", "")
	if colon != "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF" {
		t.Errorf("Fingerprint = %s", colon)
	}
	for _, s := range []string{colon, strings.ToLower(colon), plain, strings.ToLower(plain), "  " + colon + "\t"} {
		if got, err := ParseFingerprint(s); err != nil || got != want {
			t.Errorf("ParseFingerprint(%q) = %x, %v", s, got, err)
		}
	}
	for _, s := range []string{
		"",
		plain[:62],                          // too short
		plain + "00",                        // too long
		strings.Replace(plain, "0", "g", 1), // not hex
		"0" + colon[:len(colon)-1],          // colons in the wrong places
		colon + ":",                         // trailing colon
		colon[:59],                          // a SHA-1 fingerprint (20 bytes)
		strings.ReplaceAll(colon, ":", " "), // spaces
		"sha256 Fingerprint=" + colon,       // the whole openssl line
	} {
		_, err := ParseFingerprint(s)
		if want := quote(s) + " is not a SHA-256 fingerprint (64 hex digits, colons optional)"; err == nil || err.Error() != want {
			t.Errorf("ParseFingerprint(%q) err=%v, want %q", s, err, want)
		}
	}
	if _, err := ParseFingerprint(strings.Repeat("A", 1<<20)); err == nil || len(err.Error()) > 300 {
		t.Errorf("a long value is not cut: %d bytes", len(err.Error()))
	}
}

func FuzzParseFingerprint(f *testing.F) {
	f.Add("00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF")
	f.Add(strings.Repeat("ab", 32))
	f.Add("::::")
	f.Fuzz(func(t *testing.T, s string) {
		sum, err := ParseFingerprint(s)
		if err != nil {
			return
		}
		// Anything accepted round-trips through the printed form.
		if back, err := ParseFingerprint(Fingerprint(sum)); err != nil || back != sum {
			t.Fatalf("%q: round trip %x %v", s, back, err)
		}
	})
}

func TestApply(t *testing.T) {
	p := mustCompile(t, Settings{Profile: "legacy"})
	cfg := &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: []uint16{1}}
	p.Apply(cfg)
	if cfg.MinVersion != tls.VersionTLS12 || cfg.MaxVersion != tls.VersionTLS13 {
		t.Errorf("versions %x-%x", cfg.MinVersion, cfg.MaxVersion)
	}
	if !slices.Equal(cfg.CurvePreferences, p.KeyExchange) || !slices.Equal(cfg.CipherSuites, p.CipherSuites) {
		t.Error("groups or suites not applied")
	}
	cfg.CipherSuites[0] = 0
	if p.CipherSuites[0] == 0 {
		t.Error("Apply shares the policy's slice with the config")
	}
}

func TestCheckHTTP2(t *testing.T) {
	ok := []Settings{
		{Profile: "pqc"}, {Profile: "modern"}, {Profile: "legacy"}, {Profile: "all"},
		{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}},
		// TLS 1.3 only: the TLS 1.2 rule does not apply.
		{Profile: "modern", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}},
	}
	for _, s := range ok {
		if err := mustCompile(t, s).CheckHTTP2(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	bad := mustCompile(t, Settings{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}})
	if err := bad.CheckHTTP2(); err == nil || !strings.Contains(err.Error(), "HTTP/2 with TLS 1.2 needs") {
		t.Errorf("err=%v", err)
	}
}

func TestCheckCertificate(t *testing.T) {
	rsaCert, ecCert, edCert := testCert(t, keyRSA), testCert(t, keyECDSA), testCert(t, keyEd25519)
	ecdsaOnly := Settings{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}
	rsaOnly := Settings{Profile: "legacy", CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}}
	tests := []struct {
		name string
		s    Settings
		cert tls.Certificate
		ok   bool
	}{
		{"modern, any key", Settings{Profile: "modern"}, rsaCert, true},
		{"legacy rsa", Settings{Profile: "legacy"}, rsaCert, true},
		{"legacy ecdsa", Settings{Profile: "legacy"}, ecCert, true},
		{"ecdsa suites, rsa cert", ecdsaOnly, rsaCert, false},
		{"rsa suites, ecdsa cert", rsaOnly, ecCert, false},
		{"rsa suites, ed25519 cert", rsaOnly, edCert, false},
		{"ecdsa suites, ed25519 cert", ecdsaOnly, edCert, true},
		{"rsa key exchange, rsa cert", Settings{Profile: "all", CipherSuites: []string{"TLS_RSA_WITH_AES_128_GCM_SHA256"}}, rsaCert, true},
		{"tls 1.3 only, mismatched suites", Settings{Profile: "modern", CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}}, rsaCert, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := mustCompile(t, tt.s).CheckCertificate(tt.cert)
			if (err == nil) != tt.ok {
				t.Errorf("err=%v, want ok=%v", err, tt.ok)
			}
		})
	}
	if err := mustCompile(t, Settings{Profile: "legacy"}).CheckCertificate(tls.Certificate{}); err == nil {
		t.Error("an empty certificate must be an error")
	}
}

func TestDescribe(t *testing.T) {
	got := Describe(tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, CipherSuite: tls.TLS_AES_128_GCM_SHA256})
	if got != "v1.3, X25519MLKEM768, TLS_AES_128_GCM_SHA256" {
		t.Errorf("Describe=%q", got)
	}
	got = Describe(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_AES_128_GCM_SHA256})
	if got != "v1.2, TLS_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("Describe=%q", got)
	}
	if GroupName(tls.CurveP256) != "P-256" {
		t.Errorf("GroupName(P256)=%q", GroupName(tls.CurveP256))
	}
}

// Weak flags what only the "all" profile allows: a version below TLS 1.2, or
// a TLS 1.2 suite outside the legacy profile's list. TLS 1.3 never is.
func TestWeak(t *testing.T) {
	for _, tc := range []struct {
		version, suite uint16
		want           string
	}{
		{tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256, ""},
		{tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ""},
		{tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, ""},
		{tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, "v1.2, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA (no FS or AEAD)"},
		{tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, "v1.2, TLS_RSA_WITH_AES_128_GCM_SHA256 (no FS or AEAD)"},
		{tls.VersionTLS11, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, "v1.1, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"},
		{tls.VersionTLS10, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, "v1.0, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"},
	} {
		cs := tls.ConnectionState{Version: tc.version, CipherSuite: tc.suite}
		if got := Weak(cs); got != tc.want {
			t.Errorf("Weak(%s)=%q, want %q", Describe(cs), got, tc.want)
		}
	}
}

// Every name the config accepts is one Go knows, and every group Go
// supports has a config name.
func TestNameTables(t *testing.T) {
	if len(GroupNames()) != len(allGroups) {
		t.Errorf("%d group names for %d groups", len(GroupNames()), len(allGroups))
	}
	for _, id := range allGroups {
		if !slices.Contains(GroupNames(), GroupName(id)) {
			t.Errorf("group %v has no config name", id)
		}
	}
	for _, id := range allSuites() {
		if _, ok := suiteID(tls.CipherSuiteName(id)); !ok {
			t.Errorf("suite %s cannot be named", tls.CipherSuiteName(id))
		}
	}
}

func FuzzCompile(f *testing.F) {
	f.Add("legacy", "1.2", "1.3", "X25519,P-256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
	f.Add("all", "1.0", "1.1", "P-521", "TLS_RSA_WITH_RC4_128_SHA")
	f.Add("pqc", "", "", "", "")
	f.Fuzz(func(t *testing.T, profile, minV, maxV, groupList, suiteList string) {
		s := Settings{Profile: profile, MinVersion: minV, MaxVersion: maxV}
		if groupList != "" {
			s.KeyExchange = strings.Split(groupList, ",")
		}
		if suiteList != "" {
			s.CipherSuites = strings.Split(suiteList, ",")
		}
		p, _, err := Compile(s)
		if err != nil {
			return
		}
		if p.MinVersion > p.MaxVersion || len(p.KeyExchange) == 0 {
			t.Fatalf("unusable policy accepted: %+v", p)
		}
		if p.MinVersion <= tls.VersionTLS12 && len(p.CipherSuites) == 0 {
			t.Fatalf("TLS 1.2 without suites accepted: %+v", p)
		}
		if !p.Insecure() {
			if p.MinVersion < tls.VersionTLS12 {
				t.Fatalf("weak version without profile all: %+v", p)
			}
			for _, id := range p.CipherSuites {
				if !slices.Contains(legacySuites, id) {
					t.Fatalf("weak suite without profile all: %s", tls.CipherSuiteName(id))
				}
			}
		}
	})
}

func TestSettings_Inherit(t *testing.T) {
	base := Settings{
		Profile:      "legacy",
		MinVersion:   "1.2",
		MaxVersion:   "1.3",
		KeyExchange:  []string{"X25519"},
		CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
	}
	tests := []struct {
		name string
		s    Settings
		want Settings
	}{
		{"nothing set inherits everything", Settings{}, base},
		{"profile only", Settings{Profile: "pqc"},
			Settings{Profile: "pqc", MinVersion: "1.2", MaxVersion: "1.3", KeyExchange: base.KeyExchange, CipherSuites: base.CipherSuites}},
		{"every key set keeps its own", Settings{Profile: "all", MinVersion: "1.0", MaxVersion: "1.2", KeyExchange: []string{"P-256"}, CipherSuites: []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}},
			Settings{Profile: "all", MinVersion: "1.0", MaxVersion: "1.2", KeyExchange: []string{"P-256"}, CipherSuites: []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}}},
		{"an empty list counts as set", Settings{KeyExchange: []string{}},
			Settings{Profile: "legacy", MinVersion: "1.2", MaxVersion: "1.3", KeyExchange: []string{}, CipherSuites: base.CipherSuites}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.s.Inherit(base)
			if got.Profile != tt.want.Profile || got.MinVersion != tt.want.MinVersion || got.MaxVersion != tt.want.MaxVersion ||
				!slices.Equal(got.KeyExchange, tt.want.KeyExchange) || (got.KeyExchange == nil) != (tt.want.KeyExchange == nil) ||
				!slices.Equal(got.CipherSuites, tt.want.CipherSuites) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
	// An inherited empty list is still reported by Compile.
	if _, _, err := Compile(Settings{KeyExchange: []string{}}.Inherit(Settings{Profile: "modern"})); err == nil {
		t.Error("empty key_exchange compiled")
	}
	// The empty base keeps the default profile.
	if got := (Settings{}).Inherit(Settings{}); got.Profile != "" || mustCompile(t, got).Profile != DefaultProfile {
		t.Errorf("empty inherit: %+v", got)
	}
}

func TestProfileName(t *testing.T) {
	for in, want := range map[string]string{"": DefaultProfile, "  ": DefaultProfile, " PQC ": ProfilePQC, "Legacy": ProfileLegacy} {
		if got := ProfileName(in); got != want {
			t.Errorf("ProfileName(%q) = %q, want %q", in, got, want)
		}
	}
}
