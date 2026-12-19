// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build unix

package server

import "syscall"

// fdConnectionBudget returns the most client connections the process
// file-descriptor limit leaves room for (see connectionBudget), or 0 when
// it cannot be read.
func fdConnectionBudget() int {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0
	}
	return connectionBudget(uint64(rl.Cur)) //nolint:unconvert // int64 on some platforms
}
