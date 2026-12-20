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

// queryCounters count the queries to one server, or the lookups sent to one
// upstream, for the statistics report. Every one ends in exactly one of answered, blocked, servfail, errors and
// timeouts, so their sum is the query count.
type queryCounters struct {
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
func (s *queryCounters) record(res *Result, elapsed time.Duration, slow bool) {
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

// Stats returns the counters of each upstream and its servers, in priority
// order.
func (r *Resolver) Stats() []stats.UpstreamInfo {
	out := make([]stats.UpstreamInfo, len(r.ups))
	for i, u := range r.ups {
		out[i] = upstreamInfo(u)
		for _, srv := range u.servers {
			s := serverInfo(u, srv)
			s.UpstreamIndex = i
			out[i].Queries += s.Queries
			out[i].Servers = append(out[i].Servers, s)
		}
	}
	return out
}

// upstreamInfo reports the counters of upstream u itself, which count each
// lookup once, by the answer used, however many of its servers were asked.
func upstreamInfo(u *upstreamSet) stats.UpstreamInfo {
	c := &u.stats
	info := stats.UpstreamInfo{
		Name:     u.opts.Name,
		Answered: c.answered.Load(),
		Blocked:  c.blocked.Load(),
		ServFail: c.servfail.Load(),
		Errors:   c.errors.Load(),
		Timeouts: c.timeouts.Load(),
		MaxMS:    stats.MS(time.Duration(c.maxNS.Load())),
	}
	if len(u.servers) > 1 {
		info.Strategy = u.opts.Strategy
	}
	replies := info.Answered + info.Blocked + info.ServFail
	info.Lookups = replies + info.Errors + info.Timeouts
	info.AvgMS = stats.AvgMS(c.totalNS.Load(), replies)
	return info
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
