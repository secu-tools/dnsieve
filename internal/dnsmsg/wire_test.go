// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"bytes"
	"testing"

	"codeberg.org/miekg/dns"
)

// TestWireRoundTrip: Wire gives the bare message (starting with the ID, as
// on UDP and in DoH bodies), and SetWire makes Data that unpacks again.
func TestWireRoundTrip(t *testing.T) {
	q := new(dns.Msg)
	q.ID = 0xABCD
	q.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	w := Wire(q)
	if len(w) != len(q.Data)-dns.MsgPrefixSize || w[0] != 0xAB || w[1] != 0xCD {
		t.Fatalf("Wire = % x, want the message starting with the ID", w[:4])
	}

	m := new(dns.Msg)
	SetWire(m, w)
	if !bytes.Equal(m.Data, q.Data) {
		t.Fatalf("SetWire Data = % x, want % x", m.Data, q.Data)
	}
	w[0] = 0 // SetWire copied
	if err := m.Unpack(); err != nil || m.ID != 0xABCD || len(m.Question) != 1 {
		t.Fatalf("unpack after SetWire: %v, ID %x", err, m.ID)
	}

	if Wire(nil) != nil || Wire(new(dns.Msg)) != nil || Wire(&dns.Msg{Data: []byte{0}}) != nil {
		t.Error("Wire of an empty message is not nil")
	}
}

// TestCopies: PackCopy, UnpackCopy and Clone give messages and buffers that
// share nothing with their source.
func TestCopies(t *testing.T) {
	q := new(dns.Msg)
	q.ID = 7
	q.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "clone.example.com.", Class: dns.ClassINET}}}

	data := PackCopy(q)
	if data == nil || &data[0] == &q.Data[0] {
		t.Fatal("PackCopy did not copy the packed bytes")
	}
	m := UnpackCopy(data)
	if m == nil || m.Data != nil || m.ID != 7 || len(m.Question) != 1 {
		t.Fatalf("UnpackCopy = %v, want the message with Data cleared", m)
	}
	if err := m.Pack(); err != nil || &m.Data[0] == &data[0] {
		t.Fatal("a Pack of the copy wrote into the source bytes")
	}

	c := Clone(q)
	if c == nil || c == q || c.Question[0].Header().Name != "clone.example.com." {
		t.Fatalf("Clone = %v", c)
	}
	if PackCopy(nil) != nil || UnpackCopy(nil) != nil || Clone(nil) != nil {
		t.Error("nil in, want nil out")
	}
	if UnpackCopy([]byte{0, 1, 2}) != nil {
		t.Error("UnpackCopy of garbage, want nil")
	}
}

// TestReadWire: a body read by ReadWire is laid out as Msg.Data, so it
// unpacks as is; a longer body is cut at the limit, and an empty one gives
// just the zero length.
func TestReadWire(t *testing.T) {
	q := new(dns.Msg)
	q.ID = 0x1234
	q.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	d, err := ReadWire(bytes.NewReader(Wire(q)), 65535)
	if err != nil || !bytes.Equal(d, q.Data) {
		t.Fatalf("ReadWire = % x..., %v; want Data % x...", d[:4], err, q.Data[:4])
	}
	m := &dns.Msg{Data: d}
	if err := m.Unpack(); err != nil || m.ID != 0x1234 {
		t.Fatalf("unpack: %v, ID %x", err, m.ID)
	}

	// Bigger than the first read buffer, to cover growing it.
	big := bytes.Repeat([]byte{0xAA}, 3000)
	d, err = ReadWire(bytes.NewReader(big), 65535)
	if err != nil || len(d) != dns.MsgPrefixSize+3000 || d[0] != 3000>>8 || d[1] != 3000&0xFF || !bytes.Equal(d[dns.MsgPrefixSize:], big) {
		t.Errorf("ReadWire of 3000 octets: len %d, %v", len(d), err)
	}

	d, err = ReadWire(bytes.NewReader(make([]byte, 100)), 10)
	if err != nil || len(d) != dns.MsgPrefixSize+10 || d[0] != 0 || d[1] != 10 {
		t.Errorf("ReadWire over the limit = % x, %v; want 10 octets after their length", d, err)
	}
	d, err = ReadWire(bytes.NewReader(nil), 10)
	if err != nil || !bytes.Equal(d, []byte{0, 0}) {
		t.Errorf("ReadWire of an empty body = % x, %v; want 00 00", d, err)
	}
}
