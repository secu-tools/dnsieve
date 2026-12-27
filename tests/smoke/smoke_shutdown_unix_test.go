// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build smoke && !windows

package smoke_test

import (
	"os"
	"os/exec"
	"syscall"
)

// allowShutdownRequest prepares cmd, before its start, for requestShutdown.
func allowShutdownRequest(*exec.Cmd) {}

// requestShutdown asks the process to stop, as systemd and Docker do.
func requestShutdown(p *os.Process) error { return p.Signal(syscall.SIGTERM) }
