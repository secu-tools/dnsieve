// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/secu-tools/dnsieve/internal/stats"
)

// serverCounters are one upstream's counters for the statistics report.
// Every query ends in exactly one of answered, blocked, servfail, errors and
// timeouts, so their sum is the query count.
type serverCounters struct {
	answered atomic.Uint64
	blocked  atomic.Uint64
	servfail atomic.Uint64
	errors   atomic.Uint64
	timeouts atomic.Uint64
	slow     atomic.Uint64
	totalNS  atomic.Uint64 // summed over replies (errors and timeouts excluded)
	maxNS    atomic.Uint64
}

// record counts one query and how it ended; slow reports a reply slower
// than logging.slow_upstream_ms.
func (s *serverCounters) record(res *Result, elapsed time.Duration, slow bool) {
	switch {
	case res.Err != nil:
		// A cancelled query was cut short with the fan-out: no reply in time.
		if timedOut(res.Err) || errors.Is(res.Err, context.Canceled) {
			s.timeouts.Add(1)
		} else {
			s.errors.Add(1)
		}
		return
	case res.Inspect.Blocked:
		s.blocked.Add(1)
	case res.Inspect.ServFail:
		s.servfail.Add(1)
	default:
		s.answered.Add(1)
	}
	ns := uint64(max(elapsed, 0))
	s.totalNS.Add(ns)
	stats.AtomicMax(&s.maxNS, ns)
	if slow {
		s.slow.Add(1)
	}
}

// Upstreams returns how many server queries a fan-out sends when every
// server is healthy: one per upstream, or one per server of a fastest one.
func (r *Resolver) Upstreams() int {
	if r == nil {
		return 0
	}
	return r.perFanOut
}

// Stats returns each server's counters, in priority order: the servers of
// the first upstream, then of the next.
func (r *Resolver) Stats() []stats.ServerInfo {
	var out []stats.ServerInfo
	for _, u := range r.ups {
		for _, srv := range u.servers {
			out = append(out, serverInfo(u, srv))
		}
	}
	return out
}

// serverInfo reports the counters of server srv of upstream u.
func serverInfo(u *upstreamSet, srv *server) stats.ServerInfo {
	c, s := srv.client, &srv.stats
	answered, blocked, servfail := s.answered.Load(), s.blocked.Load(), s.servfail.Load()
	errs, timeouts := s.errors.Load(), s.timeouts.Load()
	replies := answered + blocked + servfail
	return stats.ServerInfo{
		Name:     u.opts.Name,
		Address:  c.String(),
		Protocol: clientProtocol(c),
		Queries:  replies + errs + timeouts,
		Answered: answered,
		Blocked:  blocked,
		ServFail: servfail,
		Errors:   errs,
		Timeouts: timeouts,
		Slow:     s.slow.Load(),
		AvgMS:    stats.AvgMS(s.totalNS.Load(), replies),
		MaxMS:    stats.MS(time.Duration(s.maxNS.Load())),
	}
}
