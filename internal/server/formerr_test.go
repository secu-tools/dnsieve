// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// A query whose header and question parse but whose remaining records do not
// is answered FORMERR (RFC 6891 s6.1.1 for a second OPT record, RFC 1035
// s4.1.1 otherwise), on the plain listener and over DoH alike.

const formErrID = 0x1234

// rawQuery is example.com/A with ID formErrID, RD set, the given header flag
// byte 2 (opcode and QR) and `opts` OPT records in the additional section.
func rawQuery(flags byte, opts int) []byte {
	b := []byte{formErrID >> 8, formErrID & 0xff, flags, 0x00, 0, 1, 0, 0, 0, 0, 0, byte(opts)}
	b = append(b, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	for i := 0; i < opts; i++ {
		b = append(b, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	}
	return b
}

func twoOPTQuery() []byte { return rawQuery(0x01, 2) }

// truncatedRecordQuery declares one additional record but holds only half of it.
func truncatedRecordQuery() []byte { return rawQuery(0x01, 1)[:len(rawQuery(0x01, 0))+5] }

// wireMsg returns a message holding the bare wire bytes b, ready to Unpack.
func wireMsg(b []byte) *dns.Msg {
	m := new(dns.Msg)
	dnsmsg.SetWire(m, b)
	return m
}

func parseReply(t *testing.T, data []byte) *dns.Msg {
	t.Helper()
	m := wireMsg(data)
	if err := m.Unpack(); err != nil {
		t.Fatalf("reply does not parse: %v", err)
	}
	return m
}

// checkFormErr asserts a FORMERR that echoes the query and carries no OPT.
func checkFormErr(t *testing.T, data []byte) {
	t.Helper()
	m := parseReply(t, data)
	if m.Rcode != dns.RcodeFormatError {
		t.Errorf("rcode = %s, want FORMERR", dns.RcodeToString[m.Rcode])
	}
	if m.ID != formErrID {
		t.Errorf("ID = %#x, want the query's %#x", m.ID, formErrID)
	}
	if !m.Response || !m.RecursionDesired {
		t.Errorf("QR=%v RD=%v, want both set", m.Response, m.RecursionDesired)
	}
	if len(m.Question) != 1 || m.Question[0].Header().Name != "example.com." || dns.RRToType(m.Question[0]) != dns.TypeA {
		t.Errorf("question = %v, want example.com. A echoed", m.Question)
	}
	if len(m.Answer) != 0 || len(m.Ns) != 0 {
		t.Errorf("answer=%d authority=%d, want none", len(m.Answer), len(m.Ns))
	}
	if arcount := binary.BigEndian.Uint16(data[10:12]); arcount != 0 {
		t.Errorf("ARCOUNT = %d, want 0: the client's OPT could not be read", arcount)
	}
}

func TestFormErrReply(t *testing.T) {
	t.Run("two OPT records", func(t *testing.T) {
		resp := formErrReply(twoOPTQuery())
		if resp == nil {
			t.Fatal("no reply")
		}
		if err := resp.Pack(); err != nil {
			t.Fatal(err)
		}
		checkFormErr(t, dnsmsg.Wire(resp))
	})
	t.Run("truncated additional record", func(t *testing.T) {
		resp := formErrReply(truncatedRecordQuery())
		if resp == nil {
			t.Fatal("no reply")
		}
		if err := resp.Pack(); err != nil {
			t.Fatal(err)
		}
		checkFormErr(t, dnsmsg.Wire(resp))
	})
	t.Run("unknown opcode stays NOTIMP", func(t *testing.T) {
		resp := formErrReply(rawQuery(0x03<<3|0x01, 2)) // opcode 3 is unassigned
		if resp == nil || resp.Rcode != dns.RcodeNotImplemented {
			t.Fatalf("reply = %v, want NOTIMP", resp)
		}
	})
	t.Run("a response gets no reply", func(t *testing.T) {
		if resp := formErrReply(rawQuery(0x81, 2)); resp != nil {
			t.Errorf("reply to a QR=1 message: %v", resp)
		}
	})
	t.Run("an unreadable question gets no reply", func(t *testing.T) {
		if resp := formErrReply(rawQuery(0x01, 0)[:15]); resp != nil {
			t.Errorf("reply to a cut-off question: %v", resp)
		}
	})
	t.Run("a query that parses is not affected", func(t *testing.T) {
		q := wireMsg(rawQuery(0x01, 1))
		if err := q.Unpack(); err != nil {
			t.Fatalf("one OPT record should parse: %v", err)
		}
	})
}

func TestDohHandler_UnparseableQuery_FORMERR(t *testing.T) {
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	for _, tc := range []struct {
		name  string
		query []byte
	}{
		{"two OPT records", twoOPTQuery()},
		{"truncated additional record", truncatedRecordQuery()},
	} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			t.Run(tc.name+" "+method, func(t *testing.T) {
				// An upstream that fails: a query that reached it would be SERVFAIL.
				handler := newTestHandler(t, []*dns.Msg{nil})
				var req *http.Request
				if method == http.MethodPost {
					req = httptest.NewRequest(method, "/dns-query", bytes.NewReader(tc.query))
					req.Header.Set("Content-Type", "application/dns-message")
				} else {
					req = httptest.NewRequest(method, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(tc.query), nil)
				}
				req.Header.Set("Accept", "application/dns-message")
				w := httptest.NewRecorder()
				dohHandler(w, req, handler, logger)

				if w.Code != http.StatusOK {
					t.Fatalf("HTTP %d (%s), want 200 carrying the DNS error (RFC 8484 s4.2.1)", w.Code, w.Body.String())
				}
				if ct := w.Header().Get("Content-Type"); ct != "application/dns-message" {
					t.Errorf("Content-Type = %q", ct)
				}
				if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", cc)
				}
				checkFormErr(t, w.Body.Bytes())
			})
		}
	}

	t.Run("an unreadable question is still HTTP 400", func(t *testing.T) {
		handler := newTestHandler(t, []*dns.Msg{nil})
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(rawQuery(0x01, 0)[:15]))
		req.Header.Set("Content-Type", "application/dns-message")
		w := httptest.NewRecorder()
		dohHandler(w, req, handler, logger)
		if w.Code != http.StatusBadRequest {
			t.Errorf("HTTP %d, want 400", w.Code)
		}
	})
}

func TestPlainListener_UnparseableQuery_FORMERR(t *testing.T) {
	control := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	handler := newTestHandler(t, []*dns.Msg{makeNormalResp(control)})
	port := downstreamFreePort(t)
	startPlainListenerOnPort(t, handler, port)
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	exchange := func(t *testing.T, network string, query []byte) []byte {
		t.Helper()
		conn, err := net.DialTimeout(network, addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if network == "tcp" {
			framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
			if _, err := conn.Write(append(framed, query...)); err != nil {
				t.Fatal(err)
			}
			var n uint16
			if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
				t.Fatalf("no TCP reply: %v", err)
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatal(err)
			}
			return buf
		}
		if _, err := conn.Write(query); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("no UDP reply: %v", err)
		}
		return buf[:n]
	}

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network+" two OPT records", func(t *testing.T) {
			checkFormErr(t, exchange(t, network, twoOPTQuery()))
		})
		t.Run(network+" truncated additional record", func(t *testing.T) {
			checkFormErr(t, exchange(t, network, truncatedRecordQuery()))
		})
		t.Run(network+" one OPT record still resolves", func(t *testing.T) {
			m := parseReply(t, exchange(t, network, rawQuery(0x01, 1)))
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
				t.Errorf("rcode=%s answers=%d, want an ordinary answer", dns.RcodeToString[m.Rcode], len(m.Answer))
			}
		})
	}
}

// The records after the question; the same bytes as dnsieve-cfw's
// test/rfc/rfc1035_unreadable_records.test.js, so both must agree. Each is
// example.com/A with ID formErrID and RD, followed by the records under test.
var longOwner = strings.Repeat("3f"+strings.Repeat("61", 63), 4) + "0461616161" + "00" // 262 octets

var unreadableQueries = [][2]string{
	{"truncated additional record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0"},
	{"two OPT records", "123401000001000000000002076578616d706c6503636f6d000001000100002904d000000000000000002904d0000000000000"},
	{"RDLENGTH past the end", "123401000001000000000001076578616d706c6503636f6d000001000100002904d000000000000a"},
	{"ARCOUNT above the records present", "123401000001000000000002076578616d706c6503636f6d000001000100002904d0000000000000"},
	{"trailing bytes after the last record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d000000000000000"},
	{"trailing bytes with no records", "123401000001000000000000076578616d706c6503636f6d000001000100"},
	{"OPT option longer than its record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0000000000006000a00080102"},
	{"OPT option header cut short", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0000000000002000a"},
	{"A record of 3 octets", "123401000001000000000002076578616d706c6503636f6d0000010001c00c000100010000003c000301020300002904d0000000000000"},
	{"A record of 5 octets", "123401000001000000000002076578616d706c6503636f6d0000010001c00c000100010000003c0005010203040500002904d0000000000000"},
	{"AAAA record of 4 octets", "123401000001000000000002076578616d706c6503636f6d0000010001c00c001c00010000003c00040102030400002904d0000000000000"},
	{"forward compression pointer", "123401000001000000000001076578616d706c6503636f6d0000010001c060000100010000003c000401020304"},
	{"pointer into a label", "123401000001000000000001076578616d706c6503636f6d0000010001c00d000100010000003c000401020304"},
	{"reserved label type 0x40", "123401000001000000000001076578616d706c6503636f6d00000100014100000100010000003c000401020304"},
	{"reserved label type 0x80", "123401000001000000000001076578616d706c6503636f6d00000100018100000100010000003c000401020304"},
	{"compression pointer loop", "123401000001000000000001076578616d706c6503636f6d00000100010161c01d000100010000003c000401020304"},
	{"owner name over 255 octets", "123401000001000000000001076578616d706c6503636f6d0000010001" + longOwner + "00010001" + "0000003c000401020304"},
}

var readableQueries = [][2]string{
	{"no additional record", "123401000001000000000000076578616d706c6503636f6d0000010001"},
	{"one OPT record", "123401000001000000000001076578616d706c6503636f6d000001000100002904d0000000000000"},
	{"one OPT record with a cookie", "123401000001000000000001076578616d706c6503636f6d000001000100002904d000000000000c000a00080102030405060708"},
	{"A record before the OPT record", "123401000001000000000002076578616d706c6503636f6d0000010001c00c000100010000003c0004c000020100002904d0000000000000"},
	{"A record with empty RDATA", "123401000001000000000001076578616d706c6503636f6d0000010001c00c000100010000003c0000"},
	{"AAAA record of 16 octets", "123401000001000000000001076578616d706c6503636f6d0000010001c00c001c00010000003c001001010101010101010101010101010101"},
	{"record in the answer section", "123401000001000100000001076578616d706c6503636f6d0000010001c00c000100010000003c0004c000020100002904d0000000000000"},
	{"unknown type RDATA", "123401000001000000000001076578616d706c6503636f6d000001000100ff0000010000003c00020102"},
	{"pointer to a suffix of the question name", "123401000001000000000001076578616d706c6503636f6d0000010001c014000100010000003c0004c0000201"},
	{"label then pointer to the question name", "123401000001000000000001076578616d706c6503636f6d00000100010161c00c000100010000003c0004c0000201"},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRecordTables_LibraryAgrees(t *testing.T) {
	for _, c := range unreadableQueries {
		if err := wireMsg(mustHex(t, c[1])).Unpack(); err == nil {
			t.Errorf("%s: parses, want an unpack error (the worker answers it FORMERR)", c[0])
		}
	}
	for _, c := range readableQueries {
		if err := wireMsg(mustHex(t, c[1])).Unpack(); err != nil {
			t.Errorf("%s: %v, want it to parse (the worker forwards it)", c[0], err)
		}
	}
}

func TestDohHandler_RecordTables(t *testing.T) {
	logger := logging.NewStdoutOnly(logging.DefaultConfig(), "test")
	control := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	post := func(t *testing.T, query []byte) *httptest.ResponseRecorder {
		handler := newTestHandler(t, []*dns.Msg{makeNormalResp(control)})
		req := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(query))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		w := httptest.NewRecorder()
		dohHandler(w, req, handler, logger)
		return w
	}
	for _, c := range unreadableQueries {
		t.Run("FORMERR "+c[0], func(t *testing.T) {
			w := post(t, mustHex(t, c[1]))
			if w.Code != http.StatusOK {
				t.Fatalf("HTTP %d (%s), want 200", w.Code, w.Body.String())
			}
			checkFormErr(t, w.Body.Bytes())
		})
	}
	for _, c := range readableQueries {
		t.Run("resolved "+c[0], func(t *testing.T) {
			w := post(t, mustHex(t, c[1]))
			if w.Code != http.StatusOK {
				t.Fatalf("HTTP %d (%s), want 200", w.Code, w.Body.String())
			}
			m := parseReply(t, w.Body.Bytes())
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
				t.Errorf("rcode=%s answers=%d, want an ordinary answer", dns.RcodeToString[m.Rcode], len(m.Answer))
			}
		})
	}
}
