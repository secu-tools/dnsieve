// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// countedQuery is example.com/A with the given opcode and section counts in
// its header, followed by body.
func countedQuery(opcode uint8, an, ns, ar uint16, body []byte) []byte {
	b := []byte{formErrID >> 8, formErrID & 0xff, opcode<<3 | 0x01, 0x00, 0, 1}
	b = binary.BigEndian.AppendUint16(b, an)
	b = binary.BigEndian.AppendUint16(b, ns)
	b = binary.BigEndian.AppendUint16(b, ar)
	b = append(b, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	return append(b, body...)
}

// questionParsed returns the query in b as the DNS library hands it to
// ServeDNS: header and question read, the rest not yet.
func questionParsed(t *testing.T, b []byte) *dns.Msg {
	t.Helper()
	m := wireMsg(b)
	m.Options = dns.MsgOptionUnpackQuestion
	if err := m.Unpack(); err != nil {
		t.Fatalf("question does not parse: %v", err)
	}
	return m
}

func TestScreenQuery_Counts(t *testing.T) {
	const pass = 0xffff
	for _, tc := range []struct {
		name       string
		opcode     uint8
		an, ns, ar uint16
		want       uint16
	}{
		{"ordinary query", dns.OpcodeQuery, 0, 0, 1, pass},
		{"OPT and TSIG", dns.OpcodeQuery, 0, 0, 2, pass},
		// A few stray records are read in full, so the reply can echo the
		// client's OPT record; rejectQuery and the parser judge them.
		{"one answer record", dns.OpcodeQuery, 1, 0, 1, pass},
		{"at the limit", dns.OpcodeQuery, 3, 3, 2, pass},
		{"one over the limit", dns.OpcodeQuery, 3, 3, 3, dns.RcodeFormatError},
		{"65535 answer records", dns.OpcodeQuery, 0xffff, 0, 0, dns.RcodeFormatError},
		{"65535 authority records", dns.OpcodeQuery, 0, 0xffff, 0, dns.RcodeFormatError},
		{"65535 additional records", dns.OpcodeQuery, 0, 0, 0xffff, dns.RcodeFormatError},
		{"every count at its maximum", dns.OpcodeQuery, 0xffff, 0xffff, 0xffff, dns.RcodeFormatError},
		// RFC 8906 s3.1.4: the opcode is judged first.
		{"NOTIFY with records", dns.OpcodeNotify, 0xffff, 0, 0, dns.RcodeNotImplemented},
		{"UPDATE with records", dns.OpcodeUpdate, 0, 0xffff, 0, dns.RcodeNotImplemented},
		{"NOTIFY with a few records", dns.OpcodeNotify, 1, 0, 0, pass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := questionParsed(t, countedQuery(tc.opcode, tc.an, tc.ns, tc.ar, nil))
			resp := screenQuery(m)
			if tc.want == pass {
				if resp != nil {
					t.Fatalf("screened with %s, want it to go on", dns.RcodeToString[resp.Rcode])
				}
				return
			}
			if resp == nil {
				t.Fatalf("not screened, want %s", dns.RcodeToString[tc.want])
			}
			if resp.Rcode != tc.want || resp.ID != formErrID || !resp.Response || len(resp.Question) != 1 {
				t.Errorf("reply rcode=%s id=%#x qr=%v questions=%d, want %s echoing the query",
					dns.RcodeToString[resp.Rcode], resp.ID, resp.Response, len(resp.Question), dns.RcodeToString[tc.want])
			}
		})
	}
}

// A message built in code has no wire bytes to read counts from.
func TestScreenQuery_NoWirePasses(t *testing.T) {
	if resp := screenQuery(new(dns.Msg)); resp != nil {
		t.Errorf("reply %v, want nil", resp)
	}
}

// bigAnswerQuery is a query of nearly 64 KB whose header truthfully counts
// thousands of answer records, the kind a full unpack turns into a large
// allocation: one record object per 11 octets of SVCB records with the root
// as owner and no RDATA.
func bigAnswerQuery() []byte {
	rr := []byte{0, 0, 64, 0, 1, 0, 0, 0, 60, 0, 0}
	n := (65535 - 64) / len(rr)
	body := make([]byte, 0, n*len(rr))
	for range n {
		body = append(body, rr...)
	}
	return countedQuery(dns.OpcodeQuery, uint16(n), 0, 0, body) //nolint:gosec // n < 6000
}

// allocated returns the fewest bytes f allocated over several runs; the
// minimum leaves out what other goroutines allocated meanwhile.
func allocated(f func()) uint64 {
	low := ^uint64(0)
	for range 5 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		low = min(low, after.TotalAlloc-before.TotalAlloc)
	}
	return low
}

// The crafted query costs a small, fixed amount to turn away on every
// transport, where a full unpack of it allocates about ten times its size.
func TestScreenQuery_CraftedQueryIsCheap(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector's own allocations hide what is measured")
	}
	q := bigAnswerQuery()
	full := allocated(func() { _ = wireMsg(q).Unpack() })
	if full < 512<<10 {
		t.Fatalf("a full unpack allocates %d bytes; the query no longer shows the cost it guards against", full)
	}
	const limit = 3 * 65536 // the request body and reply, with room to spare

	t.Run("DNS listener", func(t *testing.T) {
		ph := &plainHandler{handler: securityHandler(config.DefaultConfig()), protocol: "plain"}
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
		var w *captureWriter
		got := allocated(func() {
			w = &captureWriter{addr: addr}
			ph.ServeDNS(context.Background(), w, questionParsed(t, q))
		})
		checkFormErr(t, w.reply())
		if got > limit {
			t.Errorf("allocated %d bytes, want at most %d (a full unpack: %d)", got, limit, full)
		}
	})

	t.Run("DoH", func(t *testing.T) {
		h := securityHandler(config.DefaultConfig())
		logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
		var rec *httptest.ResponseRecorder
		got := allocated(func() {
			req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(q))
			req.Header.Set("Content-Type", "application/dns-message")
			rec = httptest.NewRecorder()
			dohHandler(rec, req, h, logger)
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d, want 200", rec.Code)
		}
		checkFormErr(t, rec.Body.Bytes())
		if got > limit {
			t.Errorf("allocated %d bytes, want at most %d (a full unpack: %d)", got, limit, full)
		}
	})
}

// captureWriter is a stream ResponseWriter that keeps what was written.
type captureWriter struct {
	dns.ResponseWriter
	addr net.Addr
	buf  bytes.Buffer
}

func (w *captureWriter) RemoteAddr() net.Addr { return w.addr }
func (w *captureWriter) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (w *captureWriter) Conn() net.Conn              { return nil }
func (w *captureWriter) Write(b []byte) (int, error) { return w.buf.Write(b) }
func (w *captureWriter) Close() error                { return nil }

// reply returns the message written, without the stream length prefix;
// nil when nothing was written.
func (w *captureWriter) reply() []byte {
	if w.buf.Len() < dns.MsgPrefixSize {
		return nil
	}
	return w.buf.Bytes()[dns.MsgPrefixSize:]
}
