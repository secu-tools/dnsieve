// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package upstream

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// TLSOptions is how a DoH or DoT client checks and negotiates TLS. The zero
// value verifies certificates and uses the default policy.
type TLSOptions struct {
	// SkipVerify skips the certificate chain and host name checks.
	SkipVerify bool
	// Pins, when set, are the SHA-256 hashes of the certificates the server
	// may present; its leaf must match one. Checked with or without
	// SkipVerify.
	Pins [][sha256.Size]byte
	// Policy is the TLS policy; nil keeps the default.
	Policy *tlspolicy.Policy
}

// NewTLSOptions compiles a tls table from the config.
func NewTLSOptions(t config.ClientTLS) (TLSOptions, error) {
	p, _, err := tlspolicy.Compile(t.Settings)
	if err != nil {
		return TLSOptions{}, err
	}
	pins, err := t.Pins()
	if err != nil {
		return TLSOptions{}, err
	}
	return TLSOptions{SkipVerify: !t.Verify(), Pins: pins, Policy: p}, nil
}

// sessionCacheSize bounds the per-client TLS session cache. crypto/tls keys it
// by ServerName and each client talks to one upstream, so this is never full.
const sessionCacheSize = 4

// tlsState checks the certificate pins of an upstream's TLS handshakes and
// records what the most recent one negotiated.
type tlsState struct {
	name   string
	logger *logging.Logger
	pins   [][sha256.Size]byte
	// last holds the most recent handshake's version, key exchange group
	// and cipher suite (see packHandshake); 0 before the first. They are
	// only formatted when read.
	last atomic.Uint64
}

// packHandshake packs what a handshake negotiated into one word, with bit 48
// set so that it is never 0.
func packHandshake(cs tls.ConnectionState) uint64 {
	return 1<<48 | uint64(cs.Version)<<32 | uint64(cs.CurveID)<<16 | uint64(cs.CipherSuite)
}

// verify runs after every handshake, a new connection or a resumed one, and
// after the chain and host name checks unless they are skipped. A resumed
// session carries the certificates of the handshake that created it, so the
// pins are checked on resumption too.
func (s *tlsState) verify(cs tls.ConnectionState) error {
	if len(s.pins) > 0 {
		if err := matchPins(cs.PeerCertificates, s.pins); err != nil {
			return err
		}
	}
	s.last.Store(packHandshake(cs))
	if s.logger == nil {
		return nil
	}
	if weak := tlspolicy.Weak(cs); weak != "" {
		s.logger.Warnf("Upstream %s uses weak TLS: %s", s.name, weak)
	} else if s.logger.DebugEnabled() {
		s.logger.Debugf("Upstream %s TLS: %s", s.name, tlspolicy.Describe(cs))
	}
	return nil
}

// matchPins checks that the leaf certificate's SHA-256 is one of pins.
func matchPins(certs []*x509.Certificate, pins [][sha256.Size]byte) error {
	if len(certs) == 0 {
		return errors.New("server sent no certificate to check against cert_sha256")
	}
	sum := sha256.Sum256(certs[0].Raw)
	for _, p := range pins {
		if sum == p {
			return nil
		}
	}
	return fmt.Errorf("certificate SHA-256 %s is not in cert_sha256", tlspolicy.Fingerprint(sum))
}

// negotiated returns the most recent handshake's summary, or "" before the
// first one.
func (s *tlsState) negotiated() string {
	v := s.last.Load()
	if v == 0 {
		return ""
	}
	return tlspolicy.Describe(tls.ConnectionState{
		Version:     uint16(v >> 32),
		CurveID:     tls.CurveID(uint16(v >> 16)),
		CipherSuite: uint16(v),
	})
}

// newUpstreamTLSConfig builds the TLS client configuration shared by the DoT
// and DoH upstream transports, so the two cannot drift apart, and the state
// that checks the pins of opts. name labels the upstream in debug logs.
//
// serverName sets SNI and is the session-cache key. DoT passes the upstream
// hostname; DoH passes "" and lets net/http derive it from the request URL.
func newUpstreamTLSConfig(name, serverName string, opts TLSOptions, logger *logging.Logger) (*tls.Config, *tlsState) {
	state := &tlsState{name: name, logger: logger, pins: opts.Pins}
	cfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: opts.SkipVerify, //nolint:gosec
		// RFC 8446 Section 2.2 / RFC 5077: resume instead of a full handshake
		// when the idle pool cannot serve a request. Resumption omits the
		// certificate chain, the bulk of the handshake.
		ClientSessionCache: tls.NewLRUClientSessionCache(sessionCacheSize),
		VerifyConnection:   state.verify,
	}
	p := opts.Policy
	if p == nil {
		p = tlspolicy.Default()
	}
	p.Apply(cfg)
	return cfg, state
}
