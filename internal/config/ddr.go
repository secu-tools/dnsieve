// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

package config

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/localzone"
)

// DDRConfig controls Discovery of Designated Resolvers (RFC 9461/9462).
type DDRConfig struct {
	Enabled bool `toml:"enabled"`
	// Hostname is the name DDR answers give for this server. Without one
	// there are none: RFC 9462 section 4 requires a name.
	Hostname string `toml:"hostname"`
}

// TargetName returns Hostname as an absolute name in lower case and in its
// ASCII form, or "" when it is empty or not a usable host name.
func (d DDRConfig) TargetName() string {
	name, err := d.targetName()
	if err != nil {
		return ""
	}
	return name
}

func (d DDRConfig) targetName() (string, error) {
	const maxName, maxLabel = 253, 63 // RFC 1035 section 2.3.4, without the root
	host := strings.TrimSpace(d.Hostname)
	if host == "" {
		return "", nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", fmt.Errorf("%q is an address, not a host name", d.Hostname)
	}
	name, ok := dnsmsg.LookupASCII(strings.TrimSuffix(host, "."))
	if !ok || name == "" || len(name) > maxName {
		return "", fmt.Errorf("%q is not a valid host name", d.Hostname)
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > maxLabel {
			return "", fmt.Errorf("%q is not a valid host name", d.Hostname)
		}
	}
	name += "."
	if name == "resolver.arpa." || strings.HasSuffix(name, ".resolver.arpa.") {
		return "", fmt.Errorf("%q cannot be used, RFC 9462 reserves resolver.arpa", d.Hostname)
	}
	return name, nil
}

// validateDDR checks the name DDR answers give. A missing one is only a
// warning, so that a config from before the setting still starts.
func (c *Config) validateDDR() (warnings []string, errors []string) {
	if !c.DDR.Enabled {
		return nil, nil
	}
	name, err := c.DDR.targetName()
	if err != nil {
		return nil, []string{fmt.Sprintf("ddr.hostname: %v", err)}
	}
	if name == "" {
		return []string{"ddr.enabled=true has no effect without ddr.hostname, the name clients use for this server"}, nil
	}
	if !c.LocalZones.Enabled {
		return nil, nil
	}
	if z, ok := localzone.New(c.LocalZones.Exclude).Match(name); ok {
		warnings = append(warnings, fmt.Sprintf("ddr.hostname %q is in the local zone %q, so clients cannot look up its address through DNSieve (see docs/configuration.md#local-zones)", c.DDR.Hostname, strings.TrimSuffix(z.Name, ".")))
	}
	return warnings, nil
}
