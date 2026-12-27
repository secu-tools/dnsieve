// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// tcpExchange sends one query over conn and waits for the start of a reply.
func tcpExchange(t *testing.T, conn net.Conn) error {
	t.Helper()
	q := makeQuery("example.com", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(q.Data); err != nil {
		return err
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Read(make([]byte, 2))
	return err
}

// A client may take a while to start the TLS handshake and to send its first
// query.
func TestStreamListeners_SlowFirstQuery(t *testing.T) {
	t.Parallel()
	const delay = 800 * time.Millisecond
	h := newTestHandler(t, []*dns.Msg{makeNormalResp(makeQuery("example.com", dns.TypeA))})
	cert := testutil.SelfSignedCert(t)
	tcpPort, dotPort := downstreamFreePort(t), downstreamFreePort(t)
	startPlainListenerOnPort(t, h, tcpPort)
	startDoTListenerOnPort(t, h, dotPort, cert)

	for _, tt := range []struct {
		name string
		port int
		tls  bool
	}{{"tcp", tcpPort, false}, {"dot", dotPort, true}} {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", tt.port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		time.Sleep(delay)
		if tt.tls {
			tc := tls.Client(conn, &tls.Config{RootCAs: cert.Pool, ServerName: "localhost"})
			if err := tc.Handshake(); err != nil {
				t.Errorf("%s: handshake after %v: %v", tt.name, delay, err)
				continue
			}
			time.Sleep(delay)
			conn = tc
		}
		if err := tcpExchange(t, conn); err != nil {
			t.Errorf("%s: no reply to a query sent %v after connecting: %v", tt.name, delay, err)
		}
	}
}

// The first reply and a cached one have the same RA and echo the question as
// the client spelled it, whatever the upstream sent.
func TestReply_RAAndQuestionSpelling(t *testing.T) {
	up := makeNormalResp(makeQuery("example.com", dns.TypeA))
	up.RecursionAvailable = false
	h, c := buildTestHandler(config.DefaultConfig(), nil, quietLogger(), mockClients([]*dns.Msg{up}), nil)
	q := makeQuery("eXaMpLe.CoM", dns.TypeA)
	for _, name := range []string{"first", "cached"} {
		r := h.HandleQuery(context.Background(), q)
		if !r.RecursionAvailable {
			t.Errorf("%s reply has RA=0", name)
		}
		if got := r.Question[0].Header().Name; got != "eXaMpLe.CoM." {
			t.Errorf("%s reply asks %q", name, got)
		}
	}
	if entry, _ := c.Get(q); entry == nil {
		t.Error("the second reply did not come from the cache")
	}
}

// An entry stored as whitelisted does not answer for a name that is not on
// the whitelist: the upstreams are asked, and here they block it.
func TestCacheHit_IgnoresWhitelistedEntry(t *testing.T) {
	q := makeQuery("ads.example.com", dns.TypeA)
	h, c := buildTestHandler(config.DefaultConfig(), nil, quietLogger(), mockClients([]*dns.Msg{makeBlockedResp(q)}), nil)
	c.Put(q, makeNormalResp(q), false, true)
	h.HandleQuery(context.Background(), q)
	if entry, _ := c.Get(q); entry == nil || !entry.Blocked || entry.Whitelisted {
		t.Errorf("entry after the query = %+v, want the block", entry)
	}
}

func TestRRDataString(t *testing.T) {
	for in, want := range map[string]string{
		`x.example. 60 IN TXT "two  spaces" "b"`: `"two  spaces" "b"`,
		`a\032b.example. 60 IN A 1.2.3.4`:        "1.2.3.4",
		"x.example. 60 IN MX 10 mail.example.":   "10 mail.example.",
	} {
		rr, err := dns.New(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := rrDataString(rr); got != want {
			t.Errorf("rrDataString(%s) = %s, want %s", in, got, want)
		}
	}
}
