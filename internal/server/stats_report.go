// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"time"

	"github.com/secu-tools/dnsieve/internal/cache"
	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/stats"
)

// statsReporter writes the statistics report to the log: at shutdown, on
// SIGUSR1 (not on Windows) and every logging.stats_interval seconds.
type statsReporter struct {
	r      *stats.Reporter
	logger *logging.Logger
}

// newStatsReporter returns the reporter of h's statistics.
func newStatsReporter(h *Handler, c *cache.Cache, cfg *config.Config, logger *logging.Logger) *statsReporter {
	src := stats.Sources{
		Cache: func() stats.CacheInfo {
			ci := c.Stats()
			ci.Enabled = cfg.Cache.Enabled
			return ci
		},
		Whitelist:   h.whitelistResolver != nil,
		LookupLimit: cfg.UpstreamSettings.MaxConcurrentLookups,
	}
	if h.resolver != nil {
		src.Upstreams = h.resolver.Stats
	}
	return &statsReporter{r: stats.NewReporter(h.stats, src), logger: logger}
}

// log writes one report. reason says why: "shutdown", "signal" or
// "interval". Text outputs get one line per topic; JSON outputs one "stats"
// event carrying the whole report.
func (s *statsReporter) log(reason string) {
	rep := s.r.Build(reason)
	ev := logging.NewGeneralEvent(logging.LevelInfo, "server", "DNSieve statistics ("+reason+")")
	ev.Type = logging.TypeStats
	ev.Stats = rep
	s.logger.LogReport(logging.LevelInfo, stats.Lines(rep), ev)
}

// every writes a report each interval until ctx ends, skipping intervals in
// which no query was served so an idle server does not fill its log.
func (s *statsReporter) every(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.r.QueriesSinceLast() == 0 {
				s.logger.Debugf("Statistics: no queries in the last %s, report skipped", stats.FormatUptime(interval))
				continue
			}
			s.log("interval")
		}
	}
}
