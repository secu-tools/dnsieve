// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build smoke && windows

package smoke_test

import (
	"os"
	"os/exec"
	"syscall"
)

// allowShutdownRequest prepares cmd, before its start, for requestShutdown: in
// a process group of its own, the request does not reach the test itself.
func allowShutdownRequest(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// requestShutdown asks the process to stop with a console Ctrl+Break, which a
// Go program receives as an interrupt. Windows has no SIGTERM.
func requestShutdown(p *os.Process) error {
	r, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent").
		Call(syscall.CTRL_BREAK_EVENT, uintptr(p.Pid))
	if r == 0 {
		return err
	}
	return nil
}
