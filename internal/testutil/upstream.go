// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package testutil

import (
	"fmt"
	"net"
	"sync"
	"testing"

	"codeberg.org/miekg/dns"
)

// Upstream is a plain DNS server on 127.0.0.1, UDP and TCP on one port, whose
// answers a test writes and which records every query it gets.
type Upstream struct {
	Addr string // host:port

	answer func(q *dns.Msg, network string) *dns.Msg

	mu      sync.Mutex
	queries []UpstreamQuery
}

// UpstreamQuery is a query an Upstream received.
type UpstreamQuery struct {
	Network string // "udp", "tcp", or the name given to Handler
	Msg     *dns.Msg
	Size    int // octets of the message, without a length prefix
}

// StartUpstream starts an Upstream that replies with what answer returns, or
// not at all when that is nil. answer may run for several queries at once. The
// server stops when the test ends.
func StartUpstream(t testing.TB, answer func(q *dns.Msg, network string) *dns.Msg) *Upstream {
	t.Helper()
	u := &Upstream{answer: answer}
	port := FreePort(t)
	u.Addr = fmt.Sprintf("127.0.0.1:%d", port)
	pc, err := net.ListenPacket("udp4", u.Addr)
	if err != nil {
		t.Fatalf("StartUpstream: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	ln, err := net.Listen("tcp4", u.Addr)
	if err != nil {
		t.Fatalf("StartUpstream: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			buf := make([]byte, dns.MsgPrefixSize+4096)
			n, from, err := pc.ReadFrom(buf[dns.MsgPrefixSize:])
			if err != nil {
				return
			}
			q := &dns.Msg{Data: buf[:dns.MsgPrefixSize+n]}
			if q.Unpack() != nil || len(q.Question) == 0 {
				continue
			}
			go func() {
				if resp := u.handle(q, "udp"); resp != nil && resp.Pack() == nil {
					_, _ = pc.WriteTo(resp.Data[dns.MsgPrefixSize:], from)
				}
			}()
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go ServeDNSStream(conn, u.Handler("tcp"))
		}
	}()
	return u
}

// Handler answers and records like the plain listeners do, for a server of
// another protocol, such as StartDoTServer. network names it in the record.
func (u *Upstream) Handler(network string) func(*dns.Msg) *dns.Msg {
	return func(q *dns.Msg) *dns.Msg { return u.handle(q, network) }
}

func (u *Upstream) handle(q *dns.Msg, network string) *dns.Msg {
	u.mu.Lock()
	u.queries = append(u.queries, UpstreamQuery{Network: network, Msg: q, Size: len(q.Data) - dns.MsgPrefixSize})
	u.mu.Unlock()
	return u.answer(q, network)
}

// Queries returns the queries received so far, in order.
func (u *Upstream) Queries() []UpstreamQuery {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]UpstreamQuery(nil), u.queries...)
}

// Calls returns how many queries were received so far.
func (u *Upstream) Calls() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.queries)
}
