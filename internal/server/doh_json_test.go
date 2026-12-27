// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// wireAnswer is a reply to a query for the wire name and qtype, with one
// record.
func wireAnswer(t *testing.T, name []byte, qtype uint16, rdHex string) *dns.Msg {
	t.Helper()
	rd, err := hex.DecodeString(rdHex)
	if err != nil {
		t.Fatal(err)
	}
	w := []byte{0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}
	w = append(binary.BigEndian.AppendUint16(append(w, name...), qtype), 0, 1)
	w = binary.BigEndian.AppendUint16(append(w, name...), qtype)
	w = append(w, 0, 1, 0, 0, 0, 60)
	w = append(binary.BigEndian.AppendUint16(w, uint16(len(rd))), rd...)
	m := new(dns.Msg)
	dnsmsg.SetWire(m, w)
	if err := m.Unpack(); err != nil {
		t.Fatalf("type %d %s: %v", qtype, rdHex, err)
	}
	return m
}

func encodeJSONReply(t *testing.T, m *dns.Msg) (jr dnsJSONResponse, body string) {
	t.Helper()
	w := httptest.NewRecorder()
	writeJSONResponse(w, m, replyInfo{}, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
	body = w.Body.String()
	if err := json.Unmarshal([]byte(body), &jr); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return jr, body
}

// TestJSONReply_RecordData checks record data against the text form its RFC
// defines, or the generic form where there is none.
func TestJSONReply_RecordData(t *testing.T) {
	for _, tc := range []struct {
		rfc   string
		qtype uint16
		rdata string
		want  string
	}{
		{"RFC 5952", 28, "00000000000000000000000000000000", `::`},
		{"RFC 5952", 28, "20010db8000000010001000100010001", `2001:db8:0:1:1:1:1:1`},
		{"RFC 5952", 28, "20010db8000000000001000000000001", `2001:db8::1:0:0:1`},
		{"RFC 5952", 28, "20010000000000010000000000000001", `2001:0:0:1::1`},
		{"RFC 5952", 28, "00000000000000000000000001020304", `::102:304`},
		{"RFC 1035", 5, "00", `.`},
		{"RFC 4343", 17, "03612e6204746573740000", `a\.b.test. .`},
		{"RFC 1035", 16, "06017f7e20803b", `"\001\127~ \128;"`},
		{"RFC 1035", 16, "0000", `"" ""`},
		{"RFC 1035", 13, "0122015c", `"\"" "\\"`},
		{"RFC 3403", 35, "000100020175034532550c215e282e2a2924215c31222100", `1 2 "u" "E2U" "!^(.*)$!\\1\"!" .`},
		{"RFC 8659", 257, "800569737375656122625c633bff2064", `128 issue "a\"b\\c;\255 d"`},
		{"RFC 8659", 257, "00056973737565", `0 issue ""`},
		{"RFC 7553", 256, "0001000261225c2062ff", `1 2 "a\"\\ b\255"`},
		{"RFC 9460", 64, "00010000000002000100010003026832000200000003000201bb00040008010203040506070800050004deadbeef0006001020010db8000000000000000000000001000700052f717b3f7d", `1 . mandatory="alpn" alpn="h2" no-default-alpn="" port="443" ipv4hint="1.2.3.4,5.6.7.8" ech="3q2+7w==" ipv6hint="2001:db8::1" dohpath="/q{?}"`},
		{"RFC 9460", 64, "000100029b00036122ff029c0000", `1 . key667="a\"\255" key668=""`},
		{"RFC 9460", 65, "0001000001000605612c5c2207", `1 . alpn="a\\\044\\\092\"\007"`},
		{"RFC 9540", 65, "0001000008000000090004001d0017", `1 . ohttp="" key9="\000\029\000\023"`},
		{"RFC 9460", 65, "0001000006001000000000000000000000ffffc0000201", `1 . ipv6hint="::ffff:192.0.2.1"`},
		{"RFC 4034", 59, "09290d02abababababababababababababababababababababababababababababababab", `2345 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB`},
		{"RFC 8078", 60, "0000030000", `0 3 0 AA==`},
		{"RFC 8078", 59, "0000000000", `0 0 0 00`},
		{"RFC 4034", 46, "00010d020000012c6a00000069ff0000092900abababababababababababababababababababababababababababababababab", `A 13 2 300 20260510034816 20260509093600 2345 . q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=`},
		{"RFC 4034", 46, "ff780d020000012cea00000069ff0000092900abababababababababababababababababababababababababababababababab", `TYPE65400 13 2 300 20940528070224 20260509093600 2345 . q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=`},
		{"RFC 4034", 47, "016600000740000000000003", `f. A TYPE54 HIP`},
		{"RFC 4034", 47, "00ff0180", `. TYPE65280`},
		{"RFC 5155", 50, "0101000a02abcd14a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5000140", `1 1 10 ABCD KMIQB9D5KMIQB9D5KMIQB9D5KMIQB9D5 A`},
		{"RFC 5155", 50, "010000000014a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", `1 0 0 - KMIQB9D5KMIQB9D5KMIQB9D5KMIQB9D5`},
		{"RFC 5155", 51, "0100000000", `1 0 0 -`},
		{"RFC 8162", 53, "030101abababababababababababababababababababababababababababababababab", `3 1 1 abababababababababababababababababababababababababababababababab`},
		{"RFC 7929", 61, "abababababababababababababababababababababababababababababababab", `q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=`},
		{"RFC 8976", 63, "000000010101abababababababababababababababababababababababababababababababab", `1 1 1 abababababababababababababababababababababababababababababababab`},
		{"RFC 7477", 62, "000000420003000460000008", `66 3 A NS AAAA`},
		{"RFC 4701", 49, "abababababababababababababababababababababababababababababababab", `q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=`},
		{"RFC 2230", 36, "000a016600", `10 f.`},
		{"RFC 2163", 26, "0001016600016700", `1 f. g.`},
		{"RFC 9606", 261, "03613d62", `"a=b"`},
		{"RFC 1876", 29, "00123513891704e870bf2e1400988cbc", `42 21 43.528 N 71 05 6.284 W -25m 1m 3000m 10m`},
		{"RFC 1876", 29, "00121613800000008000000000989680", `00 00 0.000 S 00 00 0.000 W 0m 1m 10000m 10m`},
		{"RFC 1876", 29, "01121613800000008000000000989680", `\# 16 01121613800000008000000000989680`},
		{"RFC 3597", 10, "abcd", `\# 2 abcd`},
		{"RFC 3597", 65400, "0abc", `\# 2 0abc`},
		{"RFC 3597", 65400, "", `\# 0`},
		{"RFC 1035", 16, "0568656c6c6f05776f726c64", `"hello" "world"`},
		{"RFC 1035", 15, "000a026d78016500", `10 mx.e.`},
		{"RFC 4255", 44, "0401abcd", `4 1 ABCD`},
		{"RFC 6698", 52, "030101abcd", `3 1 1 abcd`},
		{"RFC 4034", 43, "09290d02abcd", `2345 13 2 ABCD`},
		{"RFC 4398", 37, "000109290dabcd", `PKIX 2345 13 q80=`},
		{"RFC 4398", 37, "000400000012", `IPKIX 0 0 Eg==`},
		{"RFC 4398", 37, "006300010200", `99 1 2 AA==`},
		{"RFC 8005", 55, "02020002abcd1234016600", `2 abcd EjQ= f.`},
		{"RFC 8005", 55, "02020002abcd12340166000267ff00", `2 abcd EjQ= f. g\255.`},
		{"RFC 7043", 108, "00005e00532a", `00-00-5e-00-53-2a`},
		{"RFC 7043", 109, "00005eef1000002a", `00-00-5e-ef-10-00-00-2a`},
		{"RFC 6742", 104, "000a00144fffff20ee64", `10 0014:4fff:ff20:ee64`},
		{"RFC 6742", 105, "000a0a010200", `10 10.1.2.0`},
		{"RFC 6742", 106, "000a20010db811401000", `10 2001:0DB8:1140:1000`},
		{"RFC 6742", 107, "000a016600", `10 f.`},
		{"RFC 1183", 19, "03313233", `"123"`},
		{"RFC 1183", 20, "0331323303303034", `"123" "004"`},
		{"RFC 1712", 27, "022d330131022210", `"-3" "1" "\"\016"`},
		{"RFC 9859", 66, "003b0114eb016600", `CDS NOTIFY 5355 f.`},
		{"RFC 9859", 66, "003b8014eb016600", `CDS 128 5355 f.`},
		{"RFC 1706", 23, "016600", `f.`},
		{"RFC 2931", 24, "00000d020000012c6a00000069ff0000092900abcd", `TYPE0 13 2 300 20260510034816 20260509093600 2345 . q80=`},
		{"RFC 9758", 264, "ffffffffffffffff", `18446744073709551615`},
		{"RFC 8659", 257, "0003692073", `\# 5 0003692073`},
	} {
		m := wireAnswer(t, []byte("\x01e\x04test\x00"), tc.qtype, tc.rdata)
		if got := rrDataString(m.Answer[0]); got != tc.want {
			t.Errorf("%s: type %d %s = %s, want %s", tc.rfc, tc.qtype, tc.rdata, got, tc.want)
		}
	}
}

// Names are escaped wherever they appear (RFC 4343 s2.1).
func TestJSONReply_EscapedNames(t *testing.T) {
	odd := "\x05a\\ \x00\xff\x00"
	rd := hex.EncodeToString([]byte(odd))
	const want = `a\\\032\000\255.`
	for _, tc := range []struct {
		qtype  uint16
		prefix string
		data   string
	}{
		{dns.TypeCNAME, "", want},
		{dns.TypeNS, "", want},
		{dns.TypePTR, "", want},
		{dns.TypeMX, "000a", "10 " + want},
		{dns.TypeSRV, "000100020003", "1 2 3 " + want},
		{dns.TypeHTTPS, "0001", "1 " + want},
		{dns.TypeNSEC, "", want},
	} {
		m := wireAnswer(t, []byte(odd), tc.qtype, tc.prefix+rd)
		before := m.Answer[0].String()
		jr, _ := encodeJSONReply(t, m)
		if jr.Question[0].Name != want || jr.Answer[0].Name != want {
			t.Errorf("type %d: names %q, %q, want %q", tc.qtype, jr.Question[0].Name, jr.Answer[0].Name, want)
		}
		if jr.Answer[0].Data != tc.data {
			t.Errorf("type %d: data %q, want %q", tc.qtype, jr.Answer[0].Data, tc.data)
		}
		if m.Answer[0].String() != before {
			t.Errorf("type %d: the message was changed", tc.qtype)
		}
	}
}

// A record's TTL is shown when it is 0; a question has none.
func TestJSONReply_ZeroTTL(t *testing.T) {
	m := wireAnswer(t, []byte("\x01e\x00"), dns.TypeA, "c0000201")
	m.Answer[0].Header().TTL = 0
	_, body := encodeJSONReply(t, m)
	for _, want := range []string{
		`"Question":[{"name":"e.","type":1}]`,
		`"Answer":[{"name":"e.","type":1,"TTL":0,"data":"192.0.2.1"}]`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%s is not in %s", want, body)
		}
	}
}

func jsonParams(name, qtype string) url.Values {
	p := url.Values{"name": {name}}
	if qtype != "" {
		p.Set("type", qtype)
	}
	return p
}

func TestJSONParams_Type(t *testing.T) {
	for s, want := range map[string]uint16{
		"": 1, "A": 1, "aaaa": 28, "HTTPS": 65, "65": 65, "TYPE65": 65, "type65": 65, "AXFR": 252,
		"65400": 65400, "TYPE65400": 65400, "65535": 65535,
	} {
		wire, status, msg := buildQueryFromJSONParams(jsonParams("e.test", s))
		if wire == nil {
			t.Errorf("type %q: HTTP %d %s", s, status, msg)
			continue
		}
		wire = wire[dns.MsgPrefixSize:]
		if got := binary.BigEndian.Uint16(wire[12+8:]); got != want {
			t.Errorf("type %q asks for %d, want %d", s, got, want)
		}
		if class := binary.BigEndian.Uint16(wire[12+8+2:]); class != dns.ClassINET || wire[2] != 1 {
			t.Errorf("type %q: class %d, flags %#x, want IN and RD", s, class, wire[2])
		}
	}
	for _, s := range []string{"0", "TYPE0", "1abc", "TYPE", "TYPE1x", "65536", "TYPE65536", "-1", "FOO"} {
		if wire, status, _ := buildQueryFromJSONParams(jsonParams("e.test", s)); wire != nil || status != http.StatusBadRequest {
			t.Errorf("type %q: HTTP %d, want 400", s, status)
		}
	}
}

// The escapes of RFC 1035 s5.1 are read in ?name=.
func TestJSONParams_NameEscapes(t *testing.T) {
	long := strings.Repeat("a", 63)
	max := strings.Join([]string{long, long, long, long[:61]}, ".")
	for name, want := range map[string]string{
		".":                        "\x00",
		"a.b":                      "\x01a\x01b\x00",
		"a.b.":                     "\x01a\x01b\x00",
		`a\\.b`:                    "\x02a\\\x01b\x00",
		`\097\b.\000\255`:          "\x02ab\x02\x00\xff\x00",
		`a\ b`:                     "\x03a b\x00",
		"a b":                      "\x03a b\x00",
		max:                        "",
		max + ".":                  "",
		strings.Repeat(`\097`, 63): "\x3f" + long + "\x00",
	} {
		wire, status, msg := buildQueryFromJSONParams(jsonParams(name, ""))
		if wire == nil {
			t.Errorf("name %q: HTTP %d %s", name, status, msg)
			continue
		}
		if got := string(wire[dns.MsgPrefixSize+12 : len(wire)-4]); want != "" && got != want {
			t.Errorf("name %q asks for %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{
		"", `a\`, `a\1`, `a\12`, `a\1x2`, `a\256`, "..", ".a", "a..b", "a..", long + "a", max + "a",
		strings.Repeat(`\097`, 64), `a\.b`, `a\046b`,
	} {
		if wire, status, _ := buildQueryFromJSONParams(jsonParams(name, "")); wire != nil || status != http.StatusBadRequest {
			t.Errorf("name %q: HTTP %d, want 400", name, status)
		}
	}
}

// A type the server has no name for is resolved and cached like any other.
func TestJSONParams_UnknownTypeResolved(t *testing.T) {
	up := &recordingUpstream{answer: func(q *dns.Msg) *dns.Msg {
		return wireAnswer(t, []byte("\x01e\x07example\x00"), 65400, "abcd")
	}}
	h := newRecordingHandler(t, nil, up)
	for range 2 {
		jr := dohJSON(t, h, "name=e.example&type=TYPE65400")
		if len(jr.Question) != 1 || jr.Question[0].Type != 65400 {
			t.Fatalf("question = %+v", jr.Question)
		}
		if len(jr.Answer) != 1 || jr.Answer[0].Type != 65400 || jr.Answer[0].Data != `\# 2 abcd` {
			t.Fatalf("reply = %+v", jr)
		}
	}
	if n := len(up.sent()); n != 1 {
		t.Errorf("%d upstream queries, want 1", n)
	}
}

// A malformed parameter is answered with HTTP 400 by the handler.
func TestJSONParams_BadRequest(t *testing.T) {
	h := newRecordingHandler(t, nil, &recordingUpstream{})
	for _, params := range []string{"name=", "name=e.test&type=0", "name=e.test&type=1abc", "name=a%5C"} {
		req := httptest.NewRequest(http.MethodGet, "/dns-query?"+params, nil)
		req.Header.Set("Accept", "application/dns-json")
		w := httptest.NewRecorder()
		dohHandler(w, req, h, logging.NewStdoutOnly(logging.DefaultConfig(), "test"))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", params, w.Code)
		}
	}
}
