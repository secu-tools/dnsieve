// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build !unix

package server

// fdConnectionBudget returns 0: this platform has no per-process
// file-descriptor limit to fit, so max_connections applies as configured.
func fdConnectionBudget() int { return 0 }
