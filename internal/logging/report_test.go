// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package logging

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// TestLogReport: text outputs get one log line per report line; JSON
// outputs get a single "stats" event carrying the payload.
func TestLogReport(t *testing.T) {
	lines := []string{"stats ===== header =====", "stats queries  : 3 total"}
	newEvent := func() *Event {
		ev := NewGeneralEvent(LevelInfo, "server", "DNSieve statistics (test)")
		ev.Type = TypeStats
		ev.Stats = map[string]int{"total": 3}
		return ev
	}

	var text bytes.Buffer
	l := NewWriterLogger(&text, Config{StdoutMode: "info", Synchronous: true}, "test")
	l.LogReport(LevelInfo, lines, newEvent())
	out := strings.Split(strings.TrimRight(text.String(), "\n"), "\n")
	if len(out) != 2 {
		t.Fatalf("text output has %d lines, want 2:\n%s", len(out), text.String())
	}
	for i, line := range out {
		if !strings.HasPrefix(line, "INFO ") || !strings.HasSuffix(line, lines[i]) {
			t.Errorf("line %d = %q", i, line)
		}
	}

	var js bytes.Buffer
	l = NewWriterLogger(&js, Config{StdoutMode: "json", Synchronous: true}, "test")
	l.LogReport(LevelInfo, lines, newEvent())
	if n := strings.Count(js.String(), "\n"); n != 1 {
		t.Fatalf("JSON output has %d lines, want 1:\n%s", n, js.String())
	}
	var got struct {
		Type  string         `json:"type"`
		Stats map[string]int `json:"stats"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != TypeStats || got.Stats["total"] != 3 {
		t.Errorf("event = %+v", got)
	}

	var quiet bytes.Buffer
	l = NewWriterLogger(&quiet, Config{StdoutMode: "warn", Synchronous: true}, "test")
	l.LogReport(LevelInfo, lines, newEvent())
	if quiet.Len() != 0 {
		t.Errorf("info report written at warn level: %q", quiet.String())
	}
}
