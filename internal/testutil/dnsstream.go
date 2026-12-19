// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package testutil

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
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
		q, err := ReadStreamMsg(conn)
		if err != nil {
			return
		}
		resp := handler(q)
		if resp == nil {
			return
		}
		if err := resp.Pack(); err != nil {
			return
		}
		if _, err := conn.Write(resp.Data); err != nil { // already framed by Pack
			return
		}
	}
}

// ReadStreamMsg reads one DNS message framed with a 2-byte length (RFC 1035
// s4.2.2), as on TCP and TLS, and unpacks it.
func ReadStreamMsg(r io.Reader) (*dns.Msg, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	// Msg.Data is the frame: the length prefix, then the message.
	buf := make([]byte, dns.MsgPrefixSize+int(n))
	binary.BigEndian.PutUint16(buf, n)
	if _, err := io.ReadFull(r, buf[dns.MsgPrefixSize:]); err != nil {
		return nil, err
	}
	m := &dns.Msg{Data: buf}
	if err := m.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack: %w", err)
	}
	return m, nil
}

// ExchangeStream packs q, writes it framed with its length on conn and reads
// the framed reply.
func ExchangeStream(conn io.ReadWriter, q *dns.Msg) (*dns.Msg, error) {
	if err := q.Pack(); err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	if _, err := conn.Write(q.Data); err != nil { // already framed by Pack
		return nil, err
	}
	return ReadStreamMsg(conn)
}
