// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package testutil

import (
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

func TestQuery(t *testing.T) {
	q := Query("example.com", dns.TypeA)
	if got := q.Question[0].Header().Name; got != "example.com." || !q.RecursionDesired {
		t.Errorf("Query: name %q RD=%v, want example.com. and RD=1", got, q.RecursionDesired)
	}
	if u := Query("example.com.", 65280); u == nil || dns.RRToType(u.Question[0]) != 65280 {
		t.Error("an unknown qtype must still yield a query of that type")
	}
}

func TestHasEDEBlocked(t *testing.T) {
	m := new(dns.Msg)
	if HasEDEBlocked(m) {
		t.Error("no EDE: want false")
	}
	m.Pseudo = append(m.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorBlocked})
	if !HasEDEBlocked(m) {
		t.Error("EDE 15: want true")
	}
}

func TestFreePort_DistinctAndBindable(t *testing.T) {
	a, b := FreePort(t), FreePort(t)
	if a == b {
		t.Fatalf("FreePort returned %d twice", a)
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", itoa(a)))
	if err != nil {
		t.Fatalf("port %d not bindable: %v", a, err)
	}
	defer ln.Close()
	if !WaitForPort("tcp", ln.Addr().String(), time.Second) {
		t.Error("WaitForPort did not see a listening port")
	}
	if WaitForPort("tcp", net.JoinHostPort("127.0.0.1", itoa(b)), 50*time.Millisecond) {
		t.Error("WaitForPort reported a port nobody listens on")
	}
}

func TestSelfSignedCert_Verifies(t *testing.T) {
	c := SelfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{c.TLS}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if conn, err := ln.Accept(); err == nil {
			conn.(*tls.Conn).Handshake() //nolint:errcheck
			conn.Close()
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: c.Pool})
	if err != nil {
		t.Fatalf("a client trusting Pool must verify the certificate: %v", err)
	}
	conn.Close()
	if c.CertB64 == "" || c.KeyB64 == "" || len(c.CertPEM) == 0 || len(c.KeyPEM) == 0 {
		t.Error("every encoding must be filled in")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
