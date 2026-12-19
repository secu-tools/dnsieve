// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build !race

package server

// raceEnabled is set in a -race build, which adds its own allocations to
// every one the program makes.
const raceEnabled = false
