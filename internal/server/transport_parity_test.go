// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/testutil"
)

// Every listener (plain UDP, plain TCP, DoT, DoH) answers a request the same
// way: the same request checks (acceptMsg, rejectQuery, formErrReply), the
// same rcode, header and sections, the same OPT record and DO bit. Only the
// options a transport defines differ, as their RFCs require: edns-tcp-
// keepalive on plain TCP and DoT (RFC 7828; RFC 8484 s10 rules it out for
// DoH) and Padding on DoT and DoH (RFC 7830 s6: never unencrypted).

const parityQuestion = "076578616d706c6503636f6d0000010001" // example.com/A

// parityQuery is a query with ID 0x1234 and the given header flags (first
// flag octet), section counts and body after the header.
func parityQuery(flags byte, qd, an, ar int, body string) string {
	return fmt.Sprintf("1234%02x00%04x%04x0000%04x", flags, qd, an, ar) + body
}

// parityOPT is an OPT record (root owner, UDP size 1232, version 0 unless
// given, DO set) holding the given options (hex).
func parityOPT(version int, options string) string {
	return fmt.Sprintf("00002904d000%02x8000%04x", version, len(options)/2) + options
}

type parityCase struct {
	name    string
	query   string
	rcode   uint16
	withOPT bool // the reply carries an OPT record (with the query's DO bit)
}

var parityCases = []parityCase{
	{"no EDNS", parityQuery(0x01, 1, 0, 0, parityQuestion), dns.RcodeSuccess, false},
	{"EDNS with DO", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "")), dns.RcodeSuccess, true},
	{"query for RRSIG", parityQuery(0x01, 1, 0, 1, "076578616d706c6503636f6d00002e0001"+parityOPT(0, "")), dns.RcodeSuccess, true},
	{"unassigned opcode 3", parityQuery(0x19, 1, 0, 1, parityQuestion+parityOPT(0, "")), dns.RcodeNotImplemented, true},
	{"NOTIFY", parityQuery(0x21, 1, 0, 1, parityQuestion+parityOPT(0, "")), dns.RcodeNotImplemented, true},
	{"two questions", parityQuery(0x01, 2, 0, 1, parityQuestion+parityQuestion+parityOPT(0, "")), dns.RcodeFormatError, true},
	{"no question", parityQuery(0x01, 0, 0, 1, parityOPT(0, "")), dns.RcodeFormatError, true},
	{"EDNS version 1", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(1, "")), dns.RcodeBadVers, true},
	{"OPT in the answer and additional sections", parityQuery(0x01, 1, 1, 1, parityQuestion+parityOPT(0, "")+parityOPT(0, "")), dns.RcodeFormatError, true},
	{"well-formed ECS", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "0008000700011800cb0071")), dns.RcodeSuccess, true},
	{"ECS with host bits", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "0008000700011400cb0071")), dns.RcodeFormatError, true},
	{"ECS with a non-zero SCOPE", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "0008000700011818cb0071")), dns.RcodeFormatError, true},
	{"ECS FAMILY 0", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "0008000400000000")), dns.RcodeFormatError, true},
	// The library cannot parse these, so the FORMERR has no OPT record
	// (formErrReply) - on every transport alike.
	{"ECS SOURCE /33", parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "0008000900012100cb00710001")), dns.RcodeFormatError, false},
	{"two OPT records in the additional section", parityQuery(0x01, 1, 0, 2, parityQuestion+parityOPT(0, "")+parityOPT(0, "")), dns.RcodeFormatError, false},
	// More records than any query carries are refused from the header
	// (screenQuery), before the rest is read, so again no OPT record.
	{"query claiming 65535 answer records", parityQuery(0x01, 1, 0xffff, 1, parityQuestion+parityOPT(0, "")), dns.RcodeFormatError, false},
	{"NOTIFY claiming 65535 answer records", parityQuery(0x21, 1, 0xffff, 1, parityQuestion+parityOPT(0, "")), dns.RcodeNotImplemented, false},
}

// parityListeners starts every listener on one handler and returns an
// exchange function per transport, each taking raw query bytes.
func parityListeners(t *testing.T) map[string]func([]byte) *dns.Msg {
	t.Helper()
	up := &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg {
		resp := dnsmsg.NewReply(q)
		if dns.RRToType(q.Question[0]) == dns.TypeA {
			resp = makeNormalResp(q)
		}
		return resp
	}}
	h := newRecordingHandler(t, nil, up)
	cert := testutil.SelfSignedCert(t)

	plainPort, dotPort, dohPort := downstreamFreePort(t), downstreamFreePort(t), downstreamFreePort(t)
	startPlainListenerOnPort(t, h, plainPort)
	startDoTListenerOnPort(t, h, dotPort, cert)
	dohURL := startDoHListenerOnPort(t, h, dohPort, false, cert)
	tlsCfg := &tls.Config{RootCAs: cert.Pool, ServerName: "127.0.0.1"}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}

	stream := func(conn net.Conn, q []byte) *dns.Msg {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
		var n uint16
		if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
			t.Fatalf("no reply: %v", err)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		return parseReply(t, buf)
	}
	plainAddr := fmt.Sprintf("127.0.0.1:%d", plainPort)
	return map[string]func([]byte) *dns.Msg{
		"udp": func(q []byte) *dns.Msg {
			conn, err := net.DialTimeout("udp", plainAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write(q); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 65535)
			n, err := conn.Read(buf)
			if err != nil {
				t.Fatalf("no UDP reply: %v", err)
			}
			return parseReply(t, buf[:n])
		},
		"tcp": func(q []byte) *dns.Msg {
			conn, err := net.DialTimeout("tcp", plainAddr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			return stream(conn, q)
		},
		"dot": func(q []byte) *dns.Msg {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", dotPort), tlsCfg)
			if err != nil {
				t.Fatal(err)
			}
			return stream(conn, q)
		},
		"doh": func(q []byte) *dns.Msg {
			resp, err := hc.Post(dohURL+"/dns-query", "application/dns-message", bytes.NewReader(q))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("DoH HTTP %d: %s", resp.StatusCode, body)
			}
			return parseReply(t, body)
		},
	}
}

var parityTransports = []string{"udp", "tcp", "dot", "doh"}

// parityView is what must not depend on the transport.
func parityView(m *dns.Msg) string {
	return fmt.Sprintf("id=%04x opcode=%d rcode=%d rd=%v cd=%v ad=%v question=%d answer=%v ns=%v extra=%v opt=%v do=%v version=%d",
		m.ID, m.Opcode, m.Rcode, m.RecursionDesired, m.CheckingDisabled, m.AuthenticatedData,
		len(m.Question), rrTypes(m.Answer), rrTypes(m.Ns), rrTypes(m.Extra),
		edns.ClientHasEDNS(m), m.Security, m.Version)
}

func TestTransportParity_SameAnswerOnEveryListener(t *testing.T) {
	exchange := parityListeners(t)
	for _, tc := range parityCases {
		t.Run(tc.name, func(t *testing.T) {
			q, err := hex.DecodeString(tc.query)
			if err != nil {
				t.Fatal(err)
			}
			views := map[string]string{}
			for _, tr := range parityTransports {
				r := exchange[tr](q)
				views[tr] = parityView(r)
				if r.Rcode != tc.rcode {
					t.Errorf("%s: rcode %s, want %s", tr, dns.RcodeToString[r.Rcode], dns.RcodeToString[tc.rcode])
				}
				if edns.ClientHasEDNS(r) != tc.withOPT {
					t.Errorf("%s: OPT record present = %v, want %v", tr, edns.ClientHasEDNS(r), tc.withOPT)
				}
				if tc.withOPT && (!r.Security || r.Version != 0) {
					t.Errorf("%s: OPT record DO=%v version=%d, want DO copied (RFC 3225) and version 0", tr, r.Security, r.Version)
				}
			}
			for _, tr := range parityTransports[1:] {
				if views[tr] != views["udp"] {
					t.Errorf("%s differs from udp:\n  udp: %s\n  %s: %s", tr, views["udp"], tr, views[tr])
				}
			}
		})
	}
}

func TestTransportParity_TransportSpecificOptions(t *testing.T) {
	exchange := parityListeners(t)
	// EDNS query with DO and an empty Padding option.
	q, _ := hex.DecodeString(parityQuery(0x01, 1, 0, 1, parityQuestion+parityOPT(0, "000c0000")))
	want := map[string]struct{ keepalive, padded bool }{
		"udp": {false, false}, // RFC 7828 s3.3.1, RFC 7830 s6
		"tcp": {true, false},  // RFC 7828 s3.3.2, RFC 7830 s6
		"dot": {true, true},
		"doh": {false, true}, // RFC 8484 s10, RFC 7830 s4
	}
	for _, tr := range parityTransports {
		r := exchange[tr](q)
		var ka *dns.TCPKEEPALIVE
		padded := false
		for _, rr := range r.Pseudo {
			switch o := rr.(type) {
			case *dns.TCPKEEPALIVE:
				ka = o
			case *dns.PADDING:
				padded = true
			}
		}
		if (ka != nil) != want[tr].keepalive {
			t.Errorf("%s: keepalive present = %v, want %v", tr, ka != nil, want[tr].keepalive)
		}
		// RFC 7828 s3.3.2: the TIMEOUT the connection has (client_timeout_sec
		// 120 by default, in units of 100 ms).
		if ka != nil && ka.Timeout != 1200 {
			t.Errorf("%s: keepalive TIMEOUT %d, want 1200", tr, ka.Timeout)
		}
		if padded != want[tr].padded {
			t.Errorf("%s: padded = %v, want %v", tr, padded, want[tr].padded)
		}
		if padded {
			if err := r.Pack(); err == nil && len(dnsmsg.Wire(r))%468 != 0 {
				t.Errorf("%s: padded reply of %d octets, want a multiple of 468 (RFC 8467 s4.1)", tr, len(dnsmsg.Wire(r)))
			}
		}
	}
}
