// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package config

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// EDE is off by default: most clients ignore it, and it costs bytes on every
// blocked reply.
func TestDefaultConfig_Blocking(t *testing.T) {
	want := BlockingConfig{Mode: "null", IPv4: "0.0.0.0", IPv6: "::", EDECode: 0, EDEText: dnsmsg.DefaultBlockEDEText, AllTypes: true}
	if got := DefaultConfig().Blocking; got != want {
		t.Errorf("default [blocking] = %+v, want %+v", got, want)
	}
}

func TestDefaultConfigContent_BlockingMatchesDefaults(t *testing.T) {
	cfg, err := loadConfigString(t, uncommentedDefaultConfig())
	if err != nil {
		t.Fatalf("load default content: %v", err)
	}
	if cfg.Blocking != DefaultConfig().Blocking {
		t.Errorf("default config file [blocking] = %+v, want %+v", cfg.Blocking, DefaultConfig().Blocking)
	}
}

func TestValidateBlocking(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     func(*BlockingConfig)
		wantErr string // "" = valid
	}{
		{"defaults", func(*BlockingConfig) {}, ""},
		{"block page addresses", func(b *BlockingConfig) { b.IPv4, b.IPv6 = "192.0.2.10", "2001:db8::10" }, ""},
		{"EDE 15", func(b *BlockingConfig) { b.EDECode = 15 }, ""},
		{"EDE 16", func(b *BlockingConfig) { b.EDECode = 16 }, ""},
		{"EDE 17 without text", func(b *BlockingConfig) { b.EDECode, b.EDEText = 17, "" }, ""},
		{"EDE text with a name", func(b *BlockingConfig) { b.EDECode, b.EDEText = 15, "Gesperrt von {source} (\u00fc)" }, ""},
		{"ipv4 not an address", func(b *BlockingConfig) { b.IPv4 = "blocked" }, "blocking.ipv4"},
		{"ipv4 is IPv6", func(b *BlockingConfig) { b.IPv4 = "::1" }, "blocking.ipv4"},
		{"ipv4 is IPv4-mapped", func(b *BlockingConfig) { b.IPv4 = "::ffff:192.0.2.1" }, "blocking.ipv4"},
		{"ipv6 is IPv4", func(b *BlockingConfig) { b.IPv6 = "192.0.2.1" }, "blocking.ipv6"},
		{"ipv6 is IPv4-mapped", func(b *BlockingConfig) { b.IPv6 = "::ffff:192.0.2.1" }, "blocking.ipv6"},
		{"ipv6 with a zone", func(b *BlockingConfig) { b.IPv6 = "fe80::1%eth0" }, "blocking.ipv6"},
		{"EDE code 18", func(b *BlockingConfig) { b.EDECode = 18 }, "blocking.ede_code"},
		{"EDE code negative", func(b *BlockingConfig) { b.EDECode = -1 }, "blocking.ede_code"},
		{"EDE text control character", func(b *BlockingConfig) { b.EDECode, b.EDEText = 15, "Blocked\n" }, "blocking.ede_text"},
		{"EDE text invalid UTF-8", func(b *BlockingConfig) { b.EDECode, b.EDEText = 15, "Blocked \xff" }, "blocking.ede_text"},
		{"EDE text too long", func(b *BlockingConfig) { b.EDECode, b.EDEText = 15, strings.Repeat("x", maxEDETextLen+1) }, "blocking.ede_text"},
		{"EDE text unknown placeholder", func(b *BlockingConfig) { b.EDECode, b.EDEText = 15, "Blocked by {upstream}" }, "blocking.ede_text"},
		{"EDE text stray brace", func(b *BlockingConfig) { b.EDECode, b.EDEText = 15, "Blocked }" }, "blocking.ede_text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.set(&c.Blocking)
			_, errs := c.validateBlocking()
			if tc.wantErr == "" {
				if len(errs) > 0 {
					t.Errorf("unexpected errors: %v", errs)
				}
				return
			}
			if len(errs) != 1 || !strings.Contains(errs[0], tc.wantErr) {
				t.Errorf("errors %v, want one about %s", errs, tc.wantErr)
			}
		})
	}
}

// Settings that have no effect are reported, not rejected.
func TestValidateBlocking_Warnings(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*BlockingConfig)
		want string // "" = no warning
	}{
		{"defaults", func(*BlockingConfig) {}, ""},
		{"ipv4 outside null mode", func(b *BlockingConfig) { b.Mode, b.IPv4 = "nxdomain", "192.0.2.10" }, "blocking.ipv4 has no effect"},
		{"ipv6 outside null mode", func(b *BlockingConfig) { b.Mode, b.IPv6 = "nodata", "2001:db8::10" }, "blocking.ipv6 has no effect"},
		{"EDE text without a code", func(b *BlockingConfig) { b.EDEText = "Blocked" }, "blocking.ede_text has no effect"},
		{"default addresses in nxdomain mode", func(b *BlockingConfig) { b.Mode = "nxdomain" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			tc.set(&c.Blocking)
			warns, errs := c.validateBlocking()
			if len(errs) > 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
			if tc.want == "" {
				if len(warns) > 0 {
					t.Errorf("unexpected warnings: %v", warns)
				}
				return
			}
			if len(warns) != 1 || !strings.Contains(warns[0], tc.want) {
				t.Errorf("warnings %v, want one containing %q", warns, tc.want)
			}
		})
	}
}

func TestLoad_BlockingSettings(t *testing.T) {
	cfg, err := loadConfigString(t, "[blocking]\nmode = \"null\"\nipv4 = \"192.0.2.10\"\nipv6 = \"2001:db8::10\"\nede_code = 16\nede_text = \"Censored ({source})\"\nblock_all_types = false\nwait_for_same_name = true\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	want := BlockingConfig{Mode: "null", IPv4: "192.0.2.10", IPv6: "2001:db8::10", EDECode: 16, EDEText: "Censored ({source})", WaitForSameName: true}
	if cfg.Blocking != want {
		t.Errorf("[blocking] = %+v, want %+v", cfg.Blocking, want)
	}
}

// An empty ipv4 or ipv6 falls back to the default; an empty ede_text is kept,
// since it means "send the code without text".
func TestLoad_BlockingEmptyValues(t *testing.T) {
	cfg, err := loadConfigString(t, "[blocking]\nipv4 = \"\"\nipv6 = \"\"\nede_code = 15\nede_text = \"\"\n")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Blocking.IPv4 != "0.0.0.0" || cfg.Blocking.IPv6 != "::" || cfg.Blocking.EDEText != "" {
		t.Errorf("[blocking] = %+v, want default addresses and an empty ede_text", cfg.Blocking)
	}
}

func TestBlockingConfig_Reply(t *testing.T) {
	b := BlockingConfig{Mode: "nxdomain", IPv4: "192.0.2.10", IPv6: "2001:db8::10", EDECode: 17, EDEText: "Filtered"}
	want := dnsmsg.BlockReply{
		Mode:    "nxdomain",
		IPv4:    netip.MustParseAddr("192.0.2.10"),
		IPv6:    netip.MustParseAddr("2001:db8::10"),
		EDECode: 17,
		EDEText: "Filtered",
		TTL:     300,
	}
	if got := b.Reply(300); got != want {
		t.Errorf("Reply = %+v, want %+v", got, want)
	}
}

// wait_for_same_name with the cache off does nothing, and says so.
func TestValidateBlocking_WaitNeedsTheCache(t *testing.T) {
	c := DefaultConfig()
	c.Blocking.WaitForSameName = true
	if warns, _ := c.validateBlocking(); len(warns) != 0 {
		t.Errorf("warnings %v, want none with the cache on", warns)
	}
	c.Cache.Enabled = false
	warns, errs := c.validateBlocking()
	if len(errs) != 0 || len(warns) != 1 || !strings.Contains(warns[0], "wait_for_same_name") {
		t.Errorf("warnings %v errors %v, want one about wait_for_same_name", warns, errs)
	}
}
