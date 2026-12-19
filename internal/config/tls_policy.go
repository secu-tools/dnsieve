// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package config

import (
	"fmt"
	"strings"

	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// A more specific tls table overrides a general one key by key: keys it
// leaves out are taken from the general table.

// UpstreamTLS returns the TLS settings upstream u uses.
func (c *Config) UpstreamTLS(u UpstreamServer) ClientTLS {
	if u.TLS != nil {
		return u.TLS.Inherit(c.UpstreamSettings.TLS)
	}
	return c.UpstreamSettings.TLS
}

// WhitelistTLS returns the TLS settings of the whitelist resolver.
func (c *Config) WhitelistTLS() ClientTLS {
	if c.Whitelist.TLS != nil {
		return c.Whitelist.TLS.Inherit(c.UpstreamSettings.TLS)
	}
	return c.UpstreamSettings.TLS
}

// listenerTLS returns the TLS policy settings of downstream.tls, with the
// listener default profile when it names none.
func (c *Config) listenerTLS() tlspolicy.Settings {
	s := c.Downstream.TLS.Settings
	if strings.TrimSpace(s.Profile) == "" {
		s.Profile = tlspolicy.DefaultListenerProfile
	}
	return s
}

// DoTTLS returns the TLS policy settings of the DoT listener.
func (c *Config) DoTTLS() tlspolicy.Settings {
	if c.Downstream.DoT.TLS != nil {
		return c.Downstream.DoT.TLS.Inherit(c.listenerTLS())
	}
	return c.listenerTLS()
}

// DoHTLS returns the TLS policy settings of the DoH listener.
func (c *Config) DoHTLS() tlspolicy.Settings {
	if c.Downstream.DoH.TLS != nil {
		return c.Downstream.DoH.TLS.Inherit(c.listenerTLS())
	}
	return c.listenerTLS()
}

// checkPolicy compiles one tls table, reporting its problems under label.
func checkPolicy(label string, s tlspolicy.Settings) (p *tlspolicy.Policy, warnings []string, errs []string) {
	p, w, err := tlspolicy.Compile(s)
	for _, m := range w {
		warnings = append(warnings, fmt.Sprintf("%s: %s", label, m))
	}
	return p, warnings, labelErrs(label, err)
}

// checkPins reports cert_sha256 entries that do not parse.
func checkPins(label string, t ClientTLS) []string {
	_, err := t.Pins()
	return labelErrs(label, err)
}

// checkConnection reports how a DoH or DoT connection to address is
// checked, under the label where. RFC 8484 s5 requires https for DoH: an
// http:// address is accepted only with certificate verification turned
// off, and never with cert_sha256, which plain HTTP cannot check.
func checkConnection(protocol, address string, t ClientTLS, where string) (warnings []string, errors []string) {
	plainHTTP := protocol == "doh" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(address)), "http://")
	switch {
	case !plainHTTP:
		if !t.Verify() && len(t.CertSHA256) == 0 {
			warnings = append(warnings, where+": certificate verification is off")
		}
	case t.Verify():
		errors = append(errors, where+": http:// needs verify_certificates = false")
	case len(t.CertSHA256) > 0:
		errors = append(errors, where+": cert_sha256 cannot be checked over http://")
	default:
		warnings = append(warnings, where+": plain HTTP, not encrypted")
	}
	return warnings, errors
}

// validateTLSPolicies checks every tls table, whether or not it is in use.
// For each TLS connection in use it warns where the "all" profile, the only
// one that allows weak options, is in effect, and where the certificate is
// not checked at all.
func (c *Config) validateTLSPolicies() (warnings []string, errors []string) {
	warnings, errors = c.validateClientTLS()
	w, e := c.validateListenerTLS()
	return append(warnings, w...), append(errors, e...)
}

// validateClientTLS checks the tls tables of the upstreams and the whitelist
// resolver (see validateTLSPolicies).
func (c *Config) validateClientTLS() (warnings []string, errors []string) {
	add := func(w, e []string) {
		warnings = append(warnings, w...)
		errors = append(errors, e...)
	}
	insecure := func(p *tlspolicy.Policy, where string) {
		if p != nil && p.Insecure() {
			warnings = append(warnings, "Insecure TLS profile: "+where)
		}
	}
	// client checks a tls table that overrides upstream_settings.tls.
	client := func(label string, own *ClientTLS, eff ClientTLS, global *tlspolicy.Policy) *tlspolicy.Policy {
		if own == nil {
			return global
		}
		p, w, e := checkPolicy(label, eff.Settings)
		add(w, e)
		errors = append(errors, checkPins(label, *own)...)
		return p
	}

	gs := c.UpstreamSettings.TLS
	global, w, e := checkPolicy("upstream_settings.tls", gs.Settings)
	add(w, e)
	errors = append(errors, checkPins("upstream_settings.tls", gs)...)
	for i := range c.Upstream {
		for j, u := range c.Upstream[i].Endpoints() {
			label := endpointLabel(i, j, &c.Upstream[i])
			if u.Protocol == "udp" {
				if u.TLS != nil {
					errors = append(errors, label+": tls cannot be set on a udp upstream")
				}
				continue
			}
			eff := c.UpstreamTLS(u)
			insecure(client(label+": tls", u.TLS, eff, global), label)
			add(checkConnection(u.Protocol, u.Address, eff, label))
		}
	}

	if c.Whitelist.ResolverProtocol == "udp" {
		if c.Whitelist.TLS != nil {
			errors = append(errors, "whitelist.tls cannot be set with resolver_protocol = \"udp\"")
		}
	} else {
		eff := c.WhitelistTLS()
		p := client("whitelist.tls", c.Whitelist.TLS, eff, global)
		if c.Whitelist.Enabled {
			insecure(p, "whitelist resolver")
			add(checkConnection(c.Whitelist.ResolverProtocol, c.Whitelist.ResolverAddress, eff, "whitelist resolver"))
		}
	}

	return warnings, errors
}

// validateListenerTLS checks the tls tables of the DoT and DoH listeners (see
// validateTLSPolicies).
func (c *Config) validateListenerTLS() (warnings []string, errors []string) {
	add := func(w, e []string) {
		warnings = append(warnings, w...)
		errors = append(errors, e...)
	}
	insecure := func(p *tlspolicy.Policy, where string) {
		if p != nil && p.Insecure() {
			warnings = append(warnings, "Insecure TLS profile: "+where)
		}
	}
	shared, w, e := checkPolicy("downstream.tls", c.listenerTLS())
	add(w, e)

	dot := shared
	if c.Downstream.DoT.TLS != nil {
		dot, w, e = checkPolicy("downstream.dot.tls", c.DoTTLS())
		add(w, e)
	}
	if c.Downstream.DoT.Enabled {
		insecure(dot, "DoT listener")
	}

	doh := shared
	if c.Downstream.DoH.TLS != nil {
		doh, w, e = checkPolicy("downstream.doh.tls", c.DoHTLS())
		add(w, e)
		if c.Downstream.DoH.UsePlaintextHTTP {
			warnings = append(warnings, "downstream.doh.tls has no effect with use_plaintext_http")
		}
	}
	if c.Downstream.DoH.Enabled && !c.Downstream.DoH.UsePlaintextHTTP && doh != nil {
		insecure(doh, "DoH listener")
		if err := doh.CheckHTTP2(); err != nil {
			errors = append(errors, fmt.Sprintf("DoH listener: %v", err))
		}
	}
	return warnings, errors
}
