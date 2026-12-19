// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// An upstream with several servers is logged as one entry naming the
// upstream and the server that answered, with every server asked.
func TestBuildUpstreamInfos_Servers(t *testing.T) {
	q := makeQuery("example.com.", dns.TypeA)
	reply := dnsmsg.NewReply(q)
	failed := &upstream.Result{Client: "9.9.9.9:53", Protocol: "udp", Err: errors.New("connection refused"), DurationMS: 3}
	won := &upstream.Result{
		Index: 1, Client: "https://dns.example/dns-query", Name: "Provider", Protocol: "doh",
		Msg: reply, DurationMS: 40,
	}
	res := *won
	res.Attempts = []*upstream.Result{failed, won}
	res.Pending = []upstream.ServerRef{{Address: "dns.example:853", Protocol: "dot"}}

	infos := buildUpstreamInfos([]*upstream.Result{&res}, 0)
	if len(infos) != 1 {
		t.Fatalf("%d infos", len(infos))
	}
	info := infos[0]
	if info.Name != "Provider" || info.Index != 1 || info.Address != "https://dns.example/dns-query" || info.Port != 443 {
		t.Errorf("info %+v", info)
	}
	if len(info.Servers) != 3 {
		t.Fatalf("servers %+v", info.Servers)
	}
	if s := info.Servers[0]; s.Address != "9.9.9.9" || s.Port != 53 || s.Error == "" || s.Pending {
		t.Errorf("failed server %+v", s)
	}
	if s := info.Servers[1]; s.RCode != "NOERROR" || s.Error != "" {
		t.Errorf("answering server %+v", s)
	}
	if s := info.Servers[2]; !s.Pending || s.Address != "dns.example" || s.Port != 853 || s.Protocol != "dot" {
		t.Errorf("pending server %+v", s)
	}
	b, err := json.Marshal(info)
	if err != nil || !strings.Contains(string(b), `"servers":[`) || !strings.Contains(string(b), `"pending":true`) {
		t.Errorf("json %s (%v)", b, err)
	}

	// A single-server upstream with no name: no name, no servers list.
	single := &upstream.Result{Client: "9.9.9.9:53", Protocol: "udp", Msg: reply}
	info = buildUpstreamInfos([]*upstream.Result{single}, 0)[0]
	if info.Name != "" || info.Servers != nil {
		t.Errorf("single-server info %+v", info)
	}
}
