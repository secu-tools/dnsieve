// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package testutil

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"codeberg.org/miekg/dns"
)

// StartDoTServer starts a DNS-over-TLS server on 127.0.0.1 with cfg and
// returns its address. handler answers each query; onAccept, when set, sees
// each accepted connection first. The server stops when the test ends.
func StartDoTServer(t testing.TB, cfg *tls.Config, handler func(*dns.Msg) *dns.Msg, onAccept func(net.Conn)) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("start DoT listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if onAccept != nil {
				onAccept(conn)
			}
			go ServeDNSStream(conn, handler)
		}
	}()
	return ln.Addr().String()
}

// ServeDNSStream answers DNS messages on a TCP or TLS connection, each
// framed with a 2-byte length (RFC 1035 s4.2.2), until the client closes it,
// a message does not parse, or handler returns nil.
func ServeDNSStream(conn net.Conn, handler func(*dns.Msg) *dns.Msg) {
	defer conn.Close()
	for {
		var n uint16
		if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		q := &dns.Msg{Data: buf}
		if err := q.Unpack(); err != nil {
			return
		}
		resp := handler(q)
		if resp == nil {
			return
		}
		if err := resp.Pack(); err != nil {
			return
		}
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp.Data))), resp.Data...)); err != nil {
			return
		}
	}
}
