// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

// Tests for how long Resolve waits: a block ends the wait whenever it
// arrives, an allowed answer waits for every upstream, and timeout_ms bounds
// both, whatever the transport of an upstream that never answers.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// timingSlack is added to every upper time bound, so a loaded CI runner does
// not fail a test that only checks the wait ended long before it otherwise
// would have.
const timingSlack = 500 * time.Millisecond

func resolveTimed(t *testing.T, clients []Client, timeout time.Duration) (*FanOutResult, time.Duration) {
	t.Helper()
	r := NewResolverFromClients(clients, timeout, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	t.Cleanup(r.Close)
	start := time.Now()
	res := r.Resolve(context.Background(), makeQuery("example.com", dns.TypeA))
	return res, time.Since(start)
}

// A block that arrives while another upstream is still slow ends the wait at
// once, however late in the timeout it comes. min_wait_ms used to allow this
// only for a block inside its window; a later one waited for the slowest
// upstream.
func TestResolve_LateBlockEndsWait(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	slow := time.Second
	res, elapsed := resolveTimed(t, []Client{
		&mockClient{name: "fast-normal", response: makeNormalResp(q), delay: 10 * time.Millisecond},
		&mockClient{name: "late-blocker", response: makeBlockedResp(q), delay: 300 * time.Millisecond},
		&mockClient{name: "slow-normal", response: makeNormalResp(q), delay: slow},
	}, 5*time.Second)

	if !res.Blocked {
		t.Fatal("expected the late block to win")
	}
	if res.BlockedBy != "late-blocker" {
		t.Errorf("BlockedBy = %q, want late-blocker", res.BlockedBy)
	}
	if res.WaitAll == nil {
		t.Error("expected WaitAll on an early block")
	}
	if elapsed >= slow {
		t.Errorf("Resolve took %v: it waited for the slow upstream instead of returning on the block", elapsed)
	}
	if res.WaitAll != nil {
		all := res.WaitAll()
		if all[2] == nil || !all[2].OK() {
			t.Errorf("WaitAll should hold the slow upstream's answer, got %+v", all[2])
		}
	}
}

// An allowed answer is not returned until every upstream has answered, so a
// slower upstream still gets the chance to block.
func TestResolve_AllowedWaitsForEveryUpstream(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	slower := 250 * time.Millisecond
	res, elapsed := resolveTimed(t, []Client{
		&mockClient{name: "fast-normal", response: makeNormalResp(q), delay: 10 * time.Millisecond},
		&mockClient{name: "slower-normal", response: makeNormalResp(q), delay: slower},
	}, 5*time.Second)

	if res.Blocked {
		t.Fatal("unexpected block")
	}
	if elapsed < slower {
		t.Errorf("Resolve returned after %v, before the slower upstream answered at %v", elapsed, slower)
	}
	if !res.AllResponded || !res.Cacheable {
		t.Errorf("AllResponded=%v Cacheable=%v, want both true", res.AllResponded, res.Cacheable)
	}
	if res.WaitAll != nil {
		t.Error("WaitAll is only for an early block")
	}
}

// An upstream that misses the timeout is given up on: the client gets the
// best answer received when the timeout expires, and it is not cached.
func TestResolve_TimeoutServesBestAnswerUncached(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	timeout := 200 * time.Millisecond
	res, elapsed := resolveTimed(t, []Client{
		&mockClient{name: "fast-normal", response: makeNormalResp(q), delay: 10 * time.Millisecond},
		&mockClient{name: "too-slow", response: makeNormalResp(q), delay: 3 * time.Second},
	}, timeout)

	if elapsed < timeout || elapsed > timeout+timingSlack {
		t.Errorf("Resolve took %v, want about the %v timeout", elapsed, timeout)
	}
	if res.BestResponse == nil {
		t.Fatal("expected the fast upstream's answer")
	}
	if res.AllResponded || res.Cacheable {
		t.Errorf("AllResponded=%v Cacheable=%v, want both false", res.AllResponded, res.Cacheable)
	}
	if late := res.Results[1]; late == nil || !errors.Is(late.Err, context.DeadlineExceeded) {
		t.Errorf("the slow upstream should have timed out, got %+v", late)
	}
}

// A block from an upstream that misses the timeout is never seen. This is
// the cost of a low timeout_ms, which the docs warn about.
func TestResolve_BlockAfterTimeoutIsMissed(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	timeout := 200 * time.Millisecond
	res, elapsed := resolveTimed(t, []Client{
		&mockClient{name: "fast-normal", response: makeNormalResp(q), delay: 10 * time.Millisecond},
		&mockClient{name: "too-slow-blocker", response: makeBlockedResp(q), delay: 3 * time.Second},
	}, timeout)

	if elapsed > timeout+timingSlack {
		t.Errorf("Resolve took %v, want about the %v timeout", elapsed, timeout)
	}
	if res.Blocked {
		t.Error("a block arriving after the timeout should not count")
	}
	if res.Cacheable {
		t.Error("an answer missing an upstream must not be cached")
	}
}

// silentTCP accepts connections and never writes to them: a server that is
// up but does not speak TLS or DNS.
func silentTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go drainConns(ln)
	return ln.Addr().String()
}

// silentTLS completes the TLS handshake and then never answers.
func silentTLS(t *testing.T) string {
	t.Helper()
	cert := testutil.SelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert.TLS}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go drainConns(ln)
	return ln.Addr().String()
}

func drainConns(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}()
	}
}

// silentUDP reads queries and never replies.
func silentUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

// An upstream that never answers is given up on at the timeout, whatever its
// transport and wherever it stalls: before the TLS handshake, or after it.
func TestResolve_SilentUpstreamBoundedByTimeout(t *testing.T) {
	hang := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	hang.EnableHTTP2 = true
	hang.StartTLS()
	t.Cleanup(hang.Close)

	tcpDoH, tcpDoT, tlsDoT, udp := silentTCP(t), silentTCP(t), silentTLS(t), silentUDP(t)
	opts := TLSOptions{SkipVerify: true}
	cases := []struct {
		name string
		mk   func() (Client, error)
	}{
		{"doh no TLS handshake", func() (Client, error) {
			return NewDoHClient("https://"+tcpDoH+"/dns-query", opts, "auto", resolveDisabled, 10, nil)
		}},
		{"doh no HTTP reply", func() (Client, error) {
			return NewDoHClient(hang.URL+"/dns-query", opts, "auto", resolveDisabled, 10, nil)
		}},
		{"dot no TLS handshake", func() (Client, error) {
			return NewDoTClient(tcpDoT, opts, "auto", resolveDisabled, 10, nil)
		}},
		{"dot no DNS reply", func() (Client, error) {
			return NewDoTClient(tlsDoT, opts, "auto", resolveDisabled, 10, nil)
		}},
		{"udp no reply", func() (Client, error) { return NewPlainClient(udp) }},
	}

	const timeout = 300 * time.Millisecond
	q := makeQuery("example.com", dns.TypeA)
	for _, tc := range cases {
		t.Run(tc.name+" alone", func(t *testing.T) {
			dead, err := tc.mk()
			if err != nil {
				t.Fatal(err)
			}
			res, elapsed := resolveTimed(t, []Client{dead}, timeout)
			if elapsed > timeout+timingSlack {
				t.Errorf("Resolve took %v, want about the %v timeout", elapsed, timeout)
			}
			if res.BestResponse != nil {
				t.Error("no upstream answered, so there should be no response (the caller sends SERVFAIL)")
			}
		})
		t.Run(tc.name+" with a healthy upstream", func(t *testing.T) {
			dead, err := tc.mk()
			if err != nil {
				t.Fatal(err)
			}
			res, elapsed := resolveTimed(t, []Client{
				&mockClient{name: "healthy", response: makeNormalResp(q), delay: 10 * time.Millisecond},
				dead,
			}, timeout)
			if elapsed > timeout+timingSlack {
				t.Errorf("Resolve took %v, want about the %v timeout", elapsed, timeout)
			}
			if res.BestResponse == nil {
				t.Fatal("expected the healthy upstream's answer")
			}
			if res.Cacheable {
				t.Error("an answer missing an upstream must not be cached")
			}
		})
	}
}
