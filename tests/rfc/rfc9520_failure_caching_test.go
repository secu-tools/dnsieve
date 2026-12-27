// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build rfc

package rfc

import (
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

// -- RFC 9520: Negative Caching of DNS Resolution Failures --

// TestRFC9520_S3_2_FailuresAreCached: section 3.2, "Resolvers MUST implement a
// cache for resolution failures", MUST NOT send a matching query until the
// entry expires, and keep it at least 1 second.
func TestRFC9520_S3_2_FailuresAreCached(t *testing.T) {
	t.Parallel()
	for name, mode := range map[string]int32{"servfail": upServFail, "timeout": upSilent} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := startFakeUpstream(t)
			addr := startStaleProxy(t, up, nil)
			up.mode.Store(mode)
			if r := ask(t, addr, "down.example.", false, true); r.Rcode != dns.RcodeServerFailure {
				t.Fatalf("rcode %s, want SERVFAIL", dns.RcodeToString[r.Rcode])
			}
			asked := up.calls.Load()
			time.Sleep(time.Second)
			up.mode.Store(upAnswer)
			if r := ask(t, addr, "down.example.", false, true); r.Rcode != dns.RcodeServerFailure || up.calls.Load() != asked {
				t.Fatalf("after 1 s: rcode %s, %d more upstream queries; want SERVFAIL and none", dns.RcodeToString[r.Rcode], up.calls.Load()-asked)
			}
			if r := ask(t, addr, "other.example.", false, true); r.Rcode != dns.RcodeSuccess {
				t.Errorf("another name: rcode %s", dns.RcodeToString[r.Rcode])
			}
			time.Sleep(1100 * time.Millisecond)
			if r := ask(t, addr, "down.example.", false, true); r.Rcode != dns.RcodeSuccess {
				t.Errorf("after the wait: rcode %s, want the answer", dns.RcodeToString[r.Rcode])
			}
		})
	}
}
