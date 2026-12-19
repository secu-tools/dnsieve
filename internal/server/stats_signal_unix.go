// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build !windows

package server

import (
	"os"
	"os/signal"
	"syscall"
)

// statsSignalName names the signal that asks for a statistics report.
const statsSignalName = "SIGUSR1"

// notifyStatsSignal calls fn each time the process receives SIGUSR1 (as
// dnsmasq does), until stop is called. Without it Go's default action for
// SIGUSR1 would end the process.
func notifyStatsSignal(fn func()) (stop func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ch:
				fn()
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}
