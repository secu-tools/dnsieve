// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package dnsmsg

import (
	"bytes"
	"encoding/binary"
	"io"

	"codeberg.org/miekg/dns"
)

// The DNS library keeps a message's wire bytes in Msg.Data behind a 2-octet
// length, as a message is framed on TCP (RFC 1035 section 4.2.2): the
// message itself is Data[dns.MsgPrefixSize:]. Transports that carry the bare
// message (UDP payload sizes, DoH bodies, EDNS padding) use Wire and
// SetWire instead of reading or writing Data directly.

// Wire returns the message bytes of m, as packed or read: Data without its
// length prefix. nil when m holds no message.
func Wire(m *dns.Msg) []byte {
	if m == nil || len(m.Data) < dns.MsgPrefixSize {
		return nil
	}
	return m.Data[dns.MsgPrefixSize:]
}

// SetWire sets m.Data to the message bytes wire, with the length in front,
// ready for Unpack. wire is copied. A message longer than 65535 octets
// cannot be framed; its length is stored modulo 2^16, which Unpack ignores.
func SetWire(m *dns.Msg, wire []byte) {
	d := make([]byte, dns.MsgPrefixSize+len(wire))
	binary.BigEndian.PutUint16(d, uint16(len(wire)))
	copy(d[dns.MsgPrefixSize:], wire)
	m.Data = d
}

// ReadWire reads a bare message of at most limit octets from r straight
// into a buffer laid out as Msg.Data (the length in front), so it unpacks
// with no further copy. limit must not exceed 65535.
func ReadWire(r io.Reader, limit int) ([]byte, error) {
	b := bytes.NewBuffer(make([]byte, dns.MsgPrefixSize, dns.MsgPrefixSize+512))
	if _, err := b.ReadFrom(io.LimitReader(r, int64(limit))); err != nil {
		return nil, err
	}
	d := b.Bytes()
	binary.BigEndian.PutUint16(d, uint16(len(d)-dns.MsgPrefixSize)) //nolint:gosec // at most limit
	return d, nil
}

// PackCopy packs m and returns a copy of Data that nothing else holds, or nil
// when m does not pack. Packing writes m.Data, so it must not run while
// another goroutine reads m.
func PackCopy(m *dns.Msg) []byte {
	if m == nil || m.Pack() != nil {
		return nil
	}
	return append([]byte(nil), m.Data...)
}

// UnpackCopy unpacks data, as PackCopy returns it, into a new message with a
// buffer of its own, so a later Pack of it cannot write into data. Data is
// left nil: the caller changes the message before it is sent, and outdated
// bytes must not be sent by mistake. nil when data does not unpack.
func UnpackCopy(data []byte) *dns.Msg {
	if data == nil {
		return nil
	}
	m := &dns.Msg{Data: append([]byte(nil), data...)}
	if m.Unpack() != nil {
		return nil
	}
	m.Data = nil
	return m
}

// Clone returns a deep copy of m, or nil when m does not pack and unpack.
func Clone(m *dns.Msg) *dns.Msg {
	return UnpackCopy(PackCopy(m))
}

// HeaderRecords returns the records the header of wire, a bare message,
// claims past the question: the answer, authority and additional counts
// added up (RFC 1035 section 4.1.1), read without unpacking anything. ok is
// false when wire is shorter than a header.
func HeaderRecords(wire []byte) (n int, ok bool) {
	if len(wire) < dns.MsgHeaderSize {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(wire[6:])) +
		int(binary.BigEndian.Uint16(wire[8:])) +
		int(binary.BigEndian.Uint16(wire[10:])), true
}
