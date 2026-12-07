// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package tlspolicy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

type keyKind int

const (
	keyRSA keyKind = iota
	keyECDSA
	keyEd25519
)

func testCert(t *testing.T, kind keyKind) tls.Certificate {
	t.Helper()
	var pub, priv any
	switch kind {
	case keyRSA:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	case keyECDSA:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	case keyEd25519:
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = p, k
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		DNSNames:     []string{"test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// handshake connects a client and a server configured with the given
// policies (nil = Go's defaults) and returns the client's view.
func handshake(t *testing.T, cert tls.Certificate, server, client *Policy) (tls.ConnectionState, error) {
	t.Helper()
	srvCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if server != nil {
		server.Apply(srvCfg)
	}
	cliCfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed test certificate
	if client != nil {
		client.Apply(cliCfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s := tls.Server(c, srvCfg)
		_ = s.Handshake()
		s.Close()
	}()
	c, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	<-done
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer c.Close()
	return c.ConnectionState(), nil
}

// peer builds a policy outside the profiles, standing in for a server or
// client that only supports old or classical options.
func peer(min, max uint16, groups []tls.CurveID, suites ...uint16) *Policy {
	return &Policy{MinVersion: min, MaxVersion: max, KeyExchange: groups, CipherSuites: suites}
}

var (
	classicalOnly = peer(tls.VersionTLS12, tls.VersionTLS13, []tls.CurveID{tls.X25519, tls.CurveP256}, legacySuites...)
	tls12Only     = peer(tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519, tls.CurveP256}, legacySuites...)
	cbcOnly       = peer(tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519}, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
	tls10Only     = peer(tls.VersionTLS10, tls.VersionTLS10, []tls.CurveID{tls.X25519}, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
)

func TestHandshake_ProfilesAgainstPeers(t *testing.T) {
	cert := testCert(t, keyRSA)
	profiles := map[string]*Policy{}
	for _, name := range Profiles {
		profiles[name] = mustCompile(t, Settings{Profile: name})
	}
	tests := []struct {
		name    string
		profile string
		peer    *Policy
		ok      bool
		version uint16
	}{
		{"pqc vs a post-quantum peer", "pqc", nil, true, tls.VersionTLS13},
		{"pqc vs a classical-only peer", "pqc", classicalOnly, false, 0},
		{"modern vs a classical-only peer", "modern", classicalOnly, true, tls.VersionTLS13},
		{"modern vs a TLS 1.2-only peer", "modern", tls12Only, false, 0},
		{"legacy vs a TLS 1.2-only peer", "legacy", tls12Only, true, tls.VersionTLS12},
		{"legacy vs a CBC-only peer", "legacy", cbcOnly, false, 0},
		{"all vs a CBC-only peer", "all", cbcOnly, true, tls.VersionTLS12},
		{"all vs a TLS 1.0-only peer", "all", tls10Only, true, tls.VersionTLS10},
	}
	for _, tt := range tests {
		for _, dir := range []string{"as client", "as server"} {
			t.Run(tt.name+" "+dir, func(t *testing.T) {
				var st tls.ConnectionState
				var err error
				if dir == "as client" {
					st, err = handshake(t, cert, tt.peer, profiles[tt.profile])
				} else {
					st, err = handshake(t, cert, profiles[tt.profile], tt.peer)
				}
				if (err == nil) != tt.ok {
					t.Fatalf("err=%v, want ok=%v", err, tt.ok)
				}
				if tt.ok && st.Version != tt.version {
					t.Errorf("negotiated %s, want %s", tls.VersionName(st.Version), tls.VersionName(tt.version))
				}
			})
		}
	}
}

// pqc and modern negotiate a post-quantum hybrid with a peer that has one.
func TestHandshake_NegotiatesPostQuantum(t *testing.T) {
	cert := testCert(t, keyECDSA)
	for _, name := range []string{"pqc", "modern", "legacy", "all"} {
		st, err := handshake(t, cert, nil, mustCompile(t, Settings{Profile: name}))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !isPQ(st.CurveID) {
			t.Errorf("%s negotiated %s, want a post-quantum hybrid", name, GroupName(st.CurveID))
		}
	}
}

// A server that only allows one classical group still serves a default
// client, through a HelloRetryRequest rather than a failure.
func TestHandshake_HelloRetryRequest(t *testing.T) {
	cert := testCert(t, keyECDSA)
	srv := mustCompile(t, Settings{Profile: "modern", KeyExchange: []string{"P-384"}})
	st, err := handshake(t, cert, srv, nil)
	if err != nil || st.CurveID != tls.CurveP384 {
		t.Fatalf("err=%v curve=%v", err, st.CurveID)
	}
}

// An Ed25519 certificate works with the ECDSA suites in TLS 1.2, as
// CheckCertificate assumes.
func TestHandshake_Ed25519WithECDSASuites(t *testing.T) {
	cert := testCert(t, keyEd25519)
	p := mustCompile(t, Settings{Profile: "legacy", MaxVersion: "1.2", CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}})
	if st, err := handshake(t, cert, p, p); err != nil || st.Version != tls.VersionTLS12 {
		t.Fatalf("err=%v version=%x", err, st.Version)
	}
}
