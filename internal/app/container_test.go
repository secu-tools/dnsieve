// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package app

import (
	"os"
	"testing"
)

func TestIsRunningInDocker_Env(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err == nil || buildMode == "docker" {
		t.Skip("running in a container")
	}
	t.Setenv("DNSIEVE_CONTAINER", "")
	if isRunningInDocker() {
		t.Error("detected a container without any sign of one")
	}
	t.Setenv("DNSIEVE_CONTAINER", "1")
	if !isRunningInDocker() {
		t.Error("DNSIEVE_CONTAINER=1 is not detected")
	}
}
