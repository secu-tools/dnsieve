// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build windows

package server

// statsSignalName is empty: Windows has no SIGUSR1.
const statsSignalName = ""

// notifyStatsSignal does nothing on Windows, which has no SIGUSR1; reports
// come at shutdown and at logging.stats_interval.
func notifyStatsSignal(func()) (stop func()) {
	return func() {}
}
