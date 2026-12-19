// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package testutil holds helpers shared by the tests of several packages.
// Only test files import it, so it is never compiled into the dnsieve binary.
package testutil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

// Query returns a recursive (RD=1) query for name, made fully qualified, and
// qtype. A qtype the DNS library has no record type for is carried as an
// RFC 3597 unknown type instead of yielding nil.
func Query(name string, qtype uint16) *dns.Msg {
	name = dnsutil.Fqdn(name)
	if q := dnsutil.SetQuestion(new(dns.Msg), name, qtype); q != nil {
		return q
	}
	q := new(dns.Msg)
	q.ID = dns.ID()
	q.RecursionDesired = true
	q.Question = []dns.RR{&dns.RFC3597{
		Hdr:     dns.Header{Name: name, Class: dns.ClassINET},
		RFC3597: rdata.RFC3597{RRType: qtype},
	}}
	return q
}

// EDECodes returns the info codes of the Extended DNS Errors (RFC 8914) msg
// carries, in order.
func EDECodes(msg *dns.Msg) []uint16 {
	var out []uint16
	for _, rr := range msg.Pseudo {
		if e, ok := rr.(*dns.EDE); ok {
			out = append(out, e.InfoCode)
		}
	}
	return out
}

// HasEDE reports whether msg carries an Extended DNS Error with info code
// code.
func HasEDE(msg *dns.Msg, code uint16) bool {
	return slices.Contains(EDECodes(msg), code)
}

// HasEDEBlocked reports whether msg carries an Extended DNS Error with info
// code 15 (Blocked, RFC 8914).
func HasEDEBlocked(msg *dns.Msg) bool {
	return HasEDE(msg, dns.ExtendedErrorBlocked)
}

var (
	claimedMu sync.Mutex
	claimed   = map[int]bool{}
)

// FreePort returns a loopback port on which both TCP and UDP were bindable a
// moment ago, for a listener that serves both. A port is never returned twice
// within one test binary, so parallel tests cannot be handed the same one.
// The port is released before returning, so a race with another process is
// still possible; callers bind it straight away.
func FreePort(t testing.TB) int {
	t.Helper()
	for range 150 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port

		claimedMu.Lock()
		taken := claimed[port]
		if !taken {
			claimed[port] = true
		}
		claimedMu.Unlock()
		if taken {
			ln.Close()
			continue
		}

		// Check UDP while TCP is still held, so both are free together.
		udp, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
		ln.Close()
		if err != nil {
			continue
		}
		udp.Close()
		return port
	}
	t.Fatal("FreePort: no free TCP+UDP port after 150 attempts")
	return 0
}

// WaitForPort polls until a connection to addr over network succeeds or
// timeout passes, and reports whether it succeeded.
func WaitForPort(network, addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout(network, addr, 100*time.Millisecond); err == nil {
			conn.Close()
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// WaitForDNS polls until the plain DNS server on addr accepts TCP connections
// and answers over UDP, or timeout passes, and reports whether it did. The two
// listeners start separately, so an open TCP port does not mean UDP is up. The
// probe is a DDR query, which DNSieve answers without asking an upstream.
func WaitForDNS(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	if !WaitForPort("tcp", addr, timeout) {
		return false
	}
	c := dns.NewClient()
	c.Transport.ReadTimeout = 200 * time.Millisecond
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, _, err := c.Exchange(ctx, Query("_dns.resolver.arpa", dns.TypeSVCB), "udp", addr)
		cancel()
		if err == nil {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// Cert is a self-signed test certificate valid for 127.0.0.1 and localhost,
// in each form the tests use.
type Cert struct {
	TLS     tls.Certificate // for a tls.Config of a test server
	CertPEM []byte
	KeyPEM  []byte
	CertB64 string         // base64 PEM, the form [tls] cert_base64 takes
	KeyB64  string         // base64 PEM, the form [tls] key_base64 takes
	Pool    *x509.CertPool // trusts the certificate, for test clients
}

// SelfSignedCert creates a fresh ECDSA P-256 self-signed certificate valid for
// 127.0.0.1 and localhost from an hour ago for a day.
func SelfSignedCert(t testing.TB) *Cert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("SelfSignedCert: generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dnsieve-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("SelfSignedCert: create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("SelfSignedCert: parse certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("SelfSignedCert: marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &Cert{
		TLS:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		CertB64: base64.StdEncoding.EncodeToString(certPEM),
		KeyB64:  base64.StdEncoding.EncodeToString(keyPEM),
		Pool:    pool,
	}
}

// SyncBuffer is a bytes.Buffer safe for concurrent writes, for capturing
// log output written from other goroutines.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Reset empties the buffer.
func (b *SyncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
