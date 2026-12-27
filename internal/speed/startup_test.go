// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package speed

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// silentConfig has n upstreams that never reply.
func silentConfig(t *testing.T, n int) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	for range n {
		cfg.Upstream = append(cfg.Upstream, config.UpstreamServer{Address: silentUDPServer(t), Protocol: "udp"})
	}
	return cfg
}

// The startup test takes as long as its slowest server, not as long as all of
// them, and reports them in the configured order.
func TestRunTests_ServersTestedTogether(t *testing.T) {
	const timeout = 300 * time.Millisecond
	shortQueryTimeout(t, timeout)
	cfg := silentConfig(t, 5)
	answering := startMockUDPServer(t, func(q *dns.Msg) *dns.Msg { return speedAddrResp(q, "192.0.2.1") })
	cfg.Upstream = append(cfg.Upstream, config.UpstreamServer{Address: answering, Protocol: "udp"})

	start := time.Now()
	results := runTests(t.Context(), cfg, []string{"a.example", "b.example"})
	// One server takes 2 timeouts; five in turn would take 10.
	if took := time.Since(start); took < 2*timeout || took > 5*timeout {
		t.Errorf("took %v, want about %v", took, 2*timeout)
	}
	if len(results) != len(cfg.Upstream) {
		t.Fatalf("%d results, want %d", len(results), len(cfg.Upstream))
	}
	for i, r := range results {
		if r.Address != cfg.Upstream[i].Address {
			t.Errorf("result %d is for %s, want %s", i, r.Address, cfg.Upstream[i].Address)
		}
		wantOK, wantTimeouts := 0, 2
		if r.Address == answering {
			wantOK, wantTimeouts = 2, 0
		}
		if r.SuccessCount != wantOK || r.Timeouts != wantTimeouts {
			t.Errorf("result %d: %d answered, %d timeouts, want %d and %d", i, r.SuccessCount, r.Timeouts, wantOK, wantTimeouts)
		}
	}
}

// StartStartupTest does not wait for the test. Stopping it ends the queries
// under way and leaves nothing that would log later.
func TestStartStartupTest_StopEndsTheTest(t *testing.T) {
	cfg := silentConfig(t, 3) // 15 s at the default query timeout
	var buf testutil.SyncBuffer
	logger := logging.NewWriterLogger(&buf, logging.Config{Synchronous: true}, "test")

	start := time.Now()
	stop := StartStartupTest(cfg, logger)
	time.Sleep(50 * time.Millisecond) // let the queries start
	stop()
	if took := time.Since(start); took > time.Second {
		t.Errorf("starting and stopping took %v", took)
	}
	if out := buf.String(); out != "" {
		t.Errorf("a stopped test must log nothing, got:\n%s", out)
	}
	stop() // again is harmless
}

// A server is asked nothing more once the test has ended.
func TestTestServer_EndsWithContext(t *testing.T) {
	var asked atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	addr := startMockUDPServer(t, func(q *dns.Msg) *dns.Msg {
		asked.Add(1)
		cancel()
		return speedAddrResp(q, "192.0.2.1")
	})
	testServer(ctx, config.UpstreamServer{Address: addr, Protocol: "udp"}, config.ClientTLS{}, "", "auto",
		[]Target{{"a.example", []uint16{dns.TypeA, dns.TypeAAAA}}, {"b.example", []uint16{dns.TypeA}}})
	if n := asked.Load(); n != 1 {
		t.Errorf("asked %d times, want 1", n)
	}
}

// Left alone, the background test logs its results.
func TestStartStartupTest_LogsResults(t *testing.T) {
	answering := startMockUDPServer(t, func(q *dns.Msg) *dns.Msg { return speedAddrResp(q, "192.0.2.1") })
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: answering, Protocol: "udp"}}}
	var buf testutil.SyncBuffer
	logger := logging.NewWriterLogger(&buf, logging.Config{Synchronous: true}, "test")
	stop := StartStartupTest(cfg, logger)
	defer stop()
	for end := time.Now().Add(5 * time.Second); !strings.Contains(buf.String(), "success=3/3"); {
		if time.Now().After(end) {
			t.Fatalf("no result logged:\n%s", buf.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A bootstrap lookup under way ends with its context too.
func TestResolveHost_EndsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if ip, err := resolveHost(ctx, "dns.example", silentUDPServer(t), "ipv4"); err == nil {
		t.Fatalf("resolved to %s from a silent server", ip)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v after the context ended", took)
	}
}
