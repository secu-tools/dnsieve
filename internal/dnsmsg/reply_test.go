// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package dnsmsg

import (
	"testing"

	"codeberg.org/miekg/dns"
)

func TestNewReply_CopiesHeaderWithoutModifyingQuery(t *testing.T) {
	q := makeQuery("example.com", dns.TypeA)
	q.ID = 4242
	q.RecursionDesired = true
	q.CheckingDisabled = true
	q.Security = true
	q.UDPSize = 4096
	q.Pseudo = append(q.Pseudo, &dns.NSID{})

	r := NewReply(q)

	if !r.Response || r.ID != 4242 || r.Opcode != dns.OpcodeQuery {
		t.Errorf("header: QR=%v ID=%d opcode=%d", r.Response, r.ID, r.Opcode)
	}
	if !r.RecursionDesired || !r.CheckingDisabled || !r.Security {
		t.Error("RD, CD and DO must be echoed for a standard query")
	}
	if r.UDPSize != 0 || len(r.Pseudo) != 0 || len(r.Answer) != 0 {
		t.Error("EDNS fields and sections must start empty")
	}
	if len(r.Question) != 1 || r.Question[0].Header().Name != "example.com." {
		t.Errorf("question not echoed: %v", r.Question)
	}
	if q.Response || q.UDPSize != 4096 || len(q.Pseudo) != 1 {
		t.Error("NewReply must not modify the query")
	}
}

func TestNewReply_NonQueryOpcodeDropsQueryBits(t *testing.T) {
	q := makeQuery("example.com", dns.TypeSOA)
	q.Opcode = dns.OpcodeNotify
	q.RecursionDesired = true
	q.CheckingDisabled = true
	r := NewReply(q)
	if r.Opcode != dns.OpcodeNotify {
		t.Errorf("opcode = %d, want NOTIFY echoed", r.Opcode)
	}
	if r.RecursionDesired || r.CheckingDisabled {
		t.Error("RD/CD are only echoed for standard queries")
	}
}

func TestLowerName_ASCIIOnly(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.":  "example.com.",
		"example.com.":  "example.com.",
		"ban\u212a.com": "ban\u212a.com", // KELVIN SIGN is not 'K'
		"WIK\u0130.com": "wik\u0130.com", // only ASCII letters fold
	} {
		if got := LowerName(in); got != want {
			t.Errorf("LowerName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchesQuestion(t *testing.T) {
	q := makeQuery("Bank.example.com", dns.TypeA)
	same := makeQuery("bank.EXAMPLE.com", dns.TypeA)
	otherName := makeQuery("evil.example.com", dns.TypeA)
	otherType := makeQuery("bank.example.com", dns.TypeAAAA)
	otherClass := makeQuery("bank.example.com", dns.TypeA)
	otherClass.Question[0].Header().Class = dns.ClassCHAOS
	lookAlike := makeQuery("ban\u212a.example.com", dns.TypeA)
	empty := &dns.Msg{}

	tests := []struct {
		name string
		resp *dns.Msg
		want bool
	}{
		{"same question, other case", same, true},
		{"other name", otherName, false},
		{"other type", otherType, false},
		{"other class", otherClass, false},
		{"non-ASCII look-alike", lookAlike, false},
		{"no question", empty, false},
		{"nil response", nil, false},
	}
	for _, tt := range tests {
		if got := MatchesQuestion(q, tt.resp); got != tt.want {
			t.Errorf("%s: MatchesQuestion = %v, want %v", tt.name, got, tt.want)
		}
	}
}
