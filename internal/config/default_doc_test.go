// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"os"
	"strings"
	"testing"
)

// TestDefaultConfigDocMatchesTemplate keeps docs/default-config.toml, the
// published copy of the generated config, identical to the template. Line
// endings may differ: git checks the file out with CRLF on Windows.
func TestDefaultConfigDocMatchesTemplate(t *testing.T) {
	doc, err := os.ReadFile("../../docs/default-config.toml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(doc), "\r\n", "\n") != DefaultConfigContent() {
		t.Fatal("docs/default-config.toml differs from DefaultConfigContent(); regenerate it")
	}
}
