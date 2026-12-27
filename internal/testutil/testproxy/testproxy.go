// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package testproxy runs DNSieve in-process for tests, started as the real
// binary starts it. Only test files import it.
package testproxy

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/server"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// Config returns the default config with only a plain DNS listener, on a free
// loopback port, and the given plain DNS upstreams. min_ttl is 0, so TTLs are
// cached as the upstream sends them.
func Config(t testing.TB, upstreams ...string) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Upstream = nil
	for _, addr := range upstreams {
		cfg.Upstream = append(cfg.Upstream, config.UpstreamServer{Address: addr, Protocol: "udp"})
	}
	cfg.UpstreamSettings.TimeoutMS = 2000
	cfg.Downstream.Plain.Enabled = true
	cfg.Downstream.Plain.ListenAddresses = []string{"127.0.0.1"}
	cfg.Downstream.Plain.Port = testutil.FreePort(t)
	cfg.Downstream.DoT.Enabled = false
	cfg.Downstream.DoH.Enabled = false
	cfg.Whitelist.Enabled = false
	cfg.Cache.Enabled = true
	cfg.Cache.MinTTL = 0
	return cfg
}

// Start runs DNSieve with cfg until the test ends and returns the address of
// its plain listener, which cfg must enable. Every enabled listener is ready
// when it returns.
func Start(t testing.TB, cfg *config.Config) string {
	t.Helper()
	if _, errs := cfg.Validate(); len(errs) > 0 {
		t.Fatalf("config invalid: %v", errs)
	}
	lc := logging.DefaultConfig()
	lc.StdoutMode = "off"
	logger := logging.NewStdoutOnly(lc, "test")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.RunContext(ctx, cfg, logger); err != nil {
			t.Errorf("server stopped: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("server did not stop within 10s")
		}
	})

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Downstream.Plain.Port)
	if !testutil.WaitForDNS(addr, 5*time.Second) {
		t.Fatalf("DNSieve did not start on %s", addr)
	}
	for _, l := range []struct {
		enabled bool
		port    int
	}{
		{cfg.Downstream.DoT.Enabled, cfg.Downstream.DoT.Port},
		{cfg.Downstream.DoH.Enabled, cfg.Downstream.DoH.Port},
	} {
		if l.enabled && !testutil.WaitForPort("tcp", fmt.Sprintf("127.0.0.1:%d", l.port), 5*time.Second) {
			t.Fatalf("no listener on port %d", l.port)
		}
	}
	return addr
}
