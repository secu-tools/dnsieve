// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package service

import (
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func platformInstall(cfg ServiceConfig) error {
	exe, err := cfg.resolveExePath()
	if err != nil {
		return err
	}

	name := cfg.ServiceName()
	label := "com.dnsieve." + name
	plistPath := "/Library/LaunchDaemons/" + label + ".plist"

	// Check for existing service
	if _, err := os.Stat(plistPath); err == nil {
		return fmt.Errorf("service %q already exists at %s, use --uninstall to remove it first", name, plistPath)
	}

	args := cfg.ServerArgs()
	var argElements string
	for _, a := range args {
		argElements += fmt.Sprintf("\t\t<string>%s</string>\n", xmlEscape(a))
	}

	logDir := "/var/log/dnsieve"
	if cfg.LogDir != "" {
		logDir = cfg.LogDir
	}

	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>%s/%s_stdout.log</string>
	<key>StandardErrorPath</key>
	<string>%s/%s_stderr.log</string>
</dict>
</plist>
`, xmlEscape(label), xmlEscape(exe), argElements, xmlEscape(logDir), xmlEscape(name), xmlEscape(logDir), xmlEscape(name))

	os.MkdirAll(logDir, 0750)

	if err := os.WriteFile(plistPath, []byte(plist), 0644); err != nil {
		return fmt.Errorf("write plist %s: %w", plistPath, err)
	}

	out, err := exec.Command("launchctl", "load", plistPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl load: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	fmt.Printf("Service %q installed and loaded (launchd).\n", cfg.DisplayName())
	fmt.Printf("  Label: %s\n", label)
	fmt.Printf("  Plist: %s\n", plistPath)
	fmt.Printf("  Remove: dnsieve --uninstall\n")
	return nil
}

func platformUninstall(cfg ServiceConfig) error {
	services := findDNSieveServicesDarwin("/Library/LaunchDaemons")

	choices := make([]serviceChoice, len(services))
	for i, svc := range services {
		choices[i] = serviceChoice{name: svc.label, detailLabel: "Plist", detail: svc.plistPath}
	}
	idx, ok := promptServiceChoice(choices)
	if !ok {
		return nil
	}

	svc := services[idx]

	exec.Command("launchctl", "unload", svc.plistPath).Run()

	if err := os.Remove(svc.plistPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove plist: %w", err)
	}

	fmt.Printf("Service %q uninstalled (launchd).\n", svc.label)
	return nil
}

type darwinService struct {
	label     string
	plistPath string
}

func findDNSieveServicesDarwin(dir string) []darwinService {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var services []darwinService
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "com.dnsieve.") || !strings.HasSuffix(name, ".plist") {
			continue
		}
		services = append(services, darwinService{
			label:     strings.TrimSuffix(name, ".plist"),
			plistPath: filepath.Join(dir, name),
		})
	}
	return services
}

// xmlEscape escapes s for use as plist <string> content, so a path containing
// '&' or '<' yields a valid property list instead of one launchd rejects.
func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // strings.Builder writes never fail
	return b.String()
}
