// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import "codeberg.org/miekg/dns"

// InspectWireResponse unpacks raw wire bytes and inspects the result. It is a
// test helper for wire round-trip checks; production code inspects messages
// that the DNS client has already unpacked.
func InspectWireResponse(buf []byte) (*dns.Msg, InspectResult) {
	msg := new(dns.Msg)
	msg.Data = buf
	if err := msg.Unpack(); err != nil {
		return nil, InspectResult{ServFail: true, Rcode: dns.RcodeServerFailure}
	}
	return msg, InspectResponse(msg)
}
