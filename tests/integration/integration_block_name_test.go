// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build integration

package integration

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
)

// A block applies to the whole name (blocking.block_all_types and
// blocking.wait_for_same_name), end to end: a config file over a real UDP
// upstream on loopback, loaded and served the way dnsieve does.

// filterUpstream answers NXDOMAIN without a SOA (a default block signal)
// for names under ads.example, else an empty NOERROR, after delay. It
// counts its queries per record type.
func filterUpstream(t *testing.T, delay time.Duration) (string, func(uint16) int64, *atomic.Int64) {
	t.Helper()
	var mu sync.Mutex
	perType := map[uint16]int64{}
	addr, total := startUDP(t, func(q *dns.Msg) *dns.Msg {
		mu.Lock()
		perType[dns.RRToType(q.Question[0])]++
		mu.Unlock()
		time.Sleep(delay)
		resp := dnsmsg.NewReply(q)
		if strings.HasSuffix(q.Question[0].Header().Name, "ads.example.") {
			resp.Rcode = dns.RcodeNameError
		}
		return resp
	})
	count := func(qt uint16) int64 {
		mu.Lock()
		defer mu.Unlock()
		return perType[qt]
	}
	return addr, count, total
}

func askType(t *testing.T, port int, name string, qtype uint16) *dns.Msg {
	t.Helper()
	c := dns.NewClient()
	c.Transport.ReadTimeout = 5 * time.Second
	q := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(name), qtype)
	q.RecursionDesired = true
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	resp, _, err := c.Exchange(ctx, q, "udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("query %s %s: %v", name, dns.TypeToString[qtype], err)
	}
	return resp
}

func blockNameConfig(addr string, port int, wait bool) string {
	return fmt.Sprintf(`
[[upstream]]
address = %q
protocol = "udp"
name = "Filter"

[upstream_settings]
timeout_ms = 2000
bootstrap_dns = ""

[downstream.plain]
enabled = true
listen_addresses = ["127.0.0.1"]
port = %d

[blocking]
mode = "null"
wait_for_same_name = %v
`, addr, port, wait)
}

func TestBlockAllTypes_EndToEnd(t *testing.T) {
	addr, count, total := filterUpstream(t, 0)
	port, warns := serveConfigFile(t, blockNameConfig(addr, findFreePort(t), false))
	for _, w := range warns {
		if strings.Contains(w, "Unknown setting") {
			t.Errorf("config warning: %s", w)
		}
	}

	if r := askType(t, port, "x.ads.example", dns.TypeA); len(r.Answer) != 1 || firstA(r) != "0.0.0.0" {
		t.Fatalf("A reply %v, want 0.0.0.0", r)
	}
	aaaa := askType(t, port, "x.ads.example", dns.TypeAAAA)
	if len(aaaa.Answer) != 1 {
		t.Fatalf("AAAA reply %v, want ::", aaaa)
	}
	if a, ok := aaaa.Answer[0].(*dns.AAAA); !ok || !a.Addr.IsUnspecified() {
		t.Errorf("AAAA answer %v, want ::", aaaa.Answer[0])
	}
	for _, qt := range []uint16{dns.TypeHTTPS, dns.TypeTXT} {
		if r := askType(t, port, "x.ads.example", qt); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
			t.Errorf("%s reply %v, want NODATA", dns.TypeToString[qt], r)
		}
	}
	if total.Load() != 1 || count(dns.TypeA) != 1 {
		t.Errorf("upstream queries = %d, want 1 (the A lookup)", total.Load())
	}

	// A name that is not blocked: every type asks the upstream.
	askType(t, port, "fine.example", dns.TypeA)
	askType(t, port, "fine.example", dns.TypeAAAA)
	if total.Load() != 3 {
		t.Errorf("upstream queries = %d, want 3", total.Load())
	}
}

// With wait_for_same_name, the AAAA and HTTPS lookups a browser sends with
// A wait for it and are blocked with it.
func TestWaitForSameName_EndToEnd(t *testing.T) {
	addr, _, total := filterUpstream(t, 300*time.Millisecond)
	port, _ := serveConfigFile(t, blockNameConfig(addr, findFreePort(t), true))

	var wg sync.WaitGroup
	replies := make([]*dns.Msg, 3)
	for i, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		wg.Go(func() { replies[i] = askType(t, port, "y.ads.example", qt) })
		if i == 0 {
			// The A lookup reaches the upstream first.
			deadline := time.Now().Add(2 * time.Second)
			for total.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
		}
	}
	wg.Wait()
	if t.Failed() {
		return // a query got no reply, so there is nothing to check
	}
	if total.Load() != 1 {
		t.Errorf("upstream queries = %d, want 1", total.Load())
	}
	if firstA(replies[0]) != "0.0.0.0" || len(replies[1].Answer) != 1 || len(replies[2].Answer) != 0 {
		t.Errorf("replies A=%v AAAA=%v HTTPS=%v, want all blocked", replies[0].Answer, replies[1].Answer, replies[2].Answer)
	}
}
