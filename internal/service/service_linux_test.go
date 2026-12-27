// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPathUnderTmp(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/tmp", true},
		{"/tmp/dnsieve", true},
		{"/tmp/dnsieve/smoke_1/dnsieve", true},
		{"/etc/dnsieve", false},
		{"/var/log/dnsieve", false},
		{"/usr/local/bin/dnsieve", false},
		// Edge case: path that shares a prefix but is not under /tmp.
		{"/tmpfiles/dnsieve", false},
	}
	for _, tt := range tests {
		got := pathUnderTmp(tt.path)
		if got != tt.want {
			t.Errorf("pathUnderTmp(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestPathUnderHome(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/home/alice/dnsieve", true},
		{"/home/alice", true},
		{"/root", true},
		{"/root/config", true},
		{"/run/user/1000/dnsieve", true},
		{"/etc/dnsieve", false},
		{"/var/log/dnsieve", false},
		{"/usr/local/bin/dnsieve", false},
		{"/tmp/dnsieve", false},
		// Edge cases: paths that share a prefix but are not under home.
		{"/homes/dnsieve", false},
		{"/rootdir/config", false},
	}
	for _, tt := range tests {
		got := pathUnderHome(tt.path)
		if got != tt.want {
			t.Errorf("pathUnderHome(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestFindDNSieveServicesOpenWRT(t *testing.T) {
	dir := t.TempDir()
	for name, script := range map[string]string{
		"dnsieve":     "start_service() {\n    procd_set_param command /usr/bin/dnsieve\n}\n",
		"dnsieve_lan": "start_service() {\n    procd_set_param command /usr/bin/dnsieve --cfgfile /etc/lan.toml\n}\n",
		"dnsmasq":     "",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := findDNSieveServicesOpenWRT(dir)
	if len(got) != 2 || got[0].name != "dnsieve" || got[1].name != "dnsieve_lan" {
		t.Fatalf("found %+v, want dnsieve and dnsieve_lan", got)
	}
	if want := "/usr/bin/dnsieve --cfgfile /etc/lan.toml"; got[1].execStart != want {
		t.Errorf("command = %q, want %q", got[1].execStart, want)
	}
	if got := findDNSieveServicesOpenWRT(filepath.Join(dir, "missing")); len(got) != 0 {
		t.Errorf("found %+v in a missing directory", got)
	}
}
