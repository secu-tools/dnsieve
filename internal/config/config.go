// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package config provides TOML configuration loading with platform-aware
// defaults for DNSieve.
package config

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/localzone"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
)

// UpstreamServer defines one upstream: one provider, and one vote in the
// block consensus. It is reached on one server (Address and Protocol) or on
// several (Servers), which then answer for the provider in turn (Strategy).
type UpstreamServer struct {
	Address  string `toml:"address"`
	Protocol string `toml:"protocol"` // "doh", "dot", "udp"
	// BlockSignals lists the responses from this upstream that mean a block
	// (see dnsmsg.ParseBlockSignals for the syntax). Absent or empty uses
	// dnsmsg.DefaultBlockSignalNames; ["none"] never blocks. A response that
	// matches no signal passes: NOERROR and NXDOMAIN as answers, any other
	// rcode as an upstream failure.
	BlockSignals []string `toml:"block_signals,omitempty"`
	// Name identifies the upstream in the EDE text of blocked replies sent
	// to clients (blocking.ede_code), e.g. "Blocked (NextDNS)". Empty uses
	// Address, which for some providers carries an account ID (a DoH path
	// or a DoT hostname).
	Name string `toml:"name,omitempty"`
	// TLS overrides upstream_settings.tls for this upstream, key by key.
	TLS *ClientTLS `toml:"tls,omitempty"`
	// Servers lists the servers of one provider, used instead of Address
	// and Protocol. Name, BlockSignals and Strategy apply to all of them.
	Servers []UpstreamEndpoint `toml:"servers,omitempty"`
	// Strategy picks which of Servers answers a query (Strategy* values).
	// Empty means StrategyFailover.
	Strategy string `toml:"strategy,omitempty"`
}

// UpstreamEndpoint is one server of an upstream with several servers.
type UpstreamEndpoint struct {
	Address  string `toml:"address"`
	Protocol string `toml:"protocol"` // "doh", "dot", "udp"
	// TLS overrides the upstream's tls for this server, key by key.
	TLS *ClientTLS `toml:"tls,omitempty"`
}

// Server selection strategies of an upstream with several servers.
const (
	// StrategyFailover asks the first healthy server in the listed order.
	StrategyFailover = "failover"
	// StrategyRoundRobin asks the healthy servers in turn.
	StrategyRoundRobin = "round_robin"
	// StrategyRandom asks a healthy server picked at random.
	StrategyRandom = "random"
	// StrategyFastest asks every healthy server and takes the first answer.
	StrategyFastest = "fastest"
)

// maxUpstreamServers bounds the servers of one upstream.
const maxUpstreamServers = 16

// StrategyName returns the upstream's strategy, with the default filled in.
func (u *UpstreamServer) StrategyName() string {
	if u.Strategy == "" {
		return StrategyFailover
	}
	return u.Strategy
}

// Endpoints returns the servers of upstream u, each as a single-server
// UpstreamServer with u's name and block_signals, and its tls laid over
// u's. A udp server takes no tls from u: tls applies to doh and dot only.
func (u *UpstreamServer) Endpoints() []UpstreamServer {
	if len(u.Servers) == 0 {
		e := *u
		e.Servers, e.Strategy = nil, ""
		return []UpstreamServer{e}
	}
	out := make([]UpstreamServer, len(u.Servers))
	for i, s := range u.Servers {
		e := UpstreamServer{Address: s.Address, Protocol: s.Protocol, Name: u.Name, BlockSignals: u.BlockSignals, TLS: s.TLS}
		if u.TLS != nil && s.Protocol != "udp" {
			if s.TLS == nil {
				e.TLS = u.TLS
			} else {
				t := s.TLS.Inherit(*u.TLS)
				e.TLS = &t
			}
		}
		out[i] = e
	}
	return out
}

// upstreamLabel names upstream i in messages: its address, or for an
// upstream with several servers its name, or else its first server.
func upstreamLabel(i int, u *UpstreamServer) string {
	switch {
	case len(u.Servers) == 0:
		return fmt.Sprintf("upstream[%d] %s", i, u.Address)
	case strings.TrimSpace(u.Name) != "":
		return fmt.Sprintf("upstream[%d] %s", i, strings.TrimSpace(u.Name))
	default:
		return fmt.Sprintf("upstream[%d] %s", i, u.Servers[0].Address)
	}
}

// endpointLabel names server j of upstream i (index j of Endpoints) in
// messages.
func endpointLabel(i, j int, u *UpstreamServer) string {
	if len(u.Servers) == 0 {
		return upstreamLabel(i, u)
	}
	return fmt.Sprintf("upstream[%d] servers[%d] %s", i, j, u.Servers[j].Address)
}

// ParseBlockSignals compiles the upstream's block_signals list.
func (u *UpstreamServer) ParseBlockSignals() (*dnsmsg.BlockSignals, error) {
	return dnsmsg.ParseBlockSignals(u.BlockSignals)
}

// defaultMaxIdleConns is the default for upstream_settings.max_idle_conns.
// Kept in step with defaultMaxIdleConns in internal/upstream/dotpool.go,
// which applies when a client is built without going through the config.
const defaultMaxIdleConns = 128

// defaultMaxConcurrentLookups is the default for
// upstream_settings.max_concurrent_lookups.
const defaultMaxConcurrentLookups = 4096

// UpstreamSettings holds settings for upstream resolution.
type UpstreamSettings struct {
	TimeoutMS    int    `toml:"timeout_ms"`
	BootstrapDNS string `toml:"bootstrap_dns"`
	// BootstrapIPFamily controls which address family the bootstrap DNS
	// resolver queries when resolving upstream hostnames.
	// "auto" races A and AAAA and uses whichever responds first (RFC 6555).
	// "ipv4" queries only A records; use on IPv4-only hosts.
	// "ipv6" queries only AAAA records; use on IPv6-only hosts.
	BootstrapIPFamily string `toml:"bootstrap_ip_family"`
	// UpstreamTTL controls re-resolution of upstream hostnames after the
	// initial startup resolution:
	//   -1 (default): disabled, resolve once at startup.
	//    0:           TTL-based, reuse the IP for the DNS record TTL (30 s floor).
	//    1-2147483647: fixed interval in seconds.
	// In modes 0 and N>0 a background refresh starts when cache.renew_percent
	// of the TTL/interval remains. Re-resolution reuses bootstrap_dns and
	// bootstrap_ip_family; existing connections are never closed.
	UpstreamTTL int `toml:"upstream_ttl"`
	// MaxIdleConns caps the connections kept per upstream (DoT and DoH). DoT
	// pipelines up to 32 queries on each connection (RFC 7766), so one
	// upstream serves 32 x MaxIdleConns simultaneous lookups before
	// connections are shared further.
	// Default 128, which suits roughly 100 clients. 0 uses the default.
	MaxIdleConns int `toml:"max_idle_conns"`
	// MaxConcurrentLookups caps the upstream lookups in flight at once: cache
	// misses, background refreshes and whitelist resolver queries. Queries
	// joining an identical lookup already in flight do not count. A miss
	// that finds the limit reached gets a stale answer if serve-stale has
	// one, else SERVFAIL. Default 1024; 0 = no limit.
	MaxConcurrentLookups int `toml:"max_concurrent_lookups"`
	// MaxLookupsPerClient is the most of those lookups one client may hold
	// while the server is busy (see LookupFairnessThreshold); 0 = no
	// per-client share.
	MaxLookupsPerClient int `toml:"max_lookups_per_client"`
	// LookupQuotaExempt lists addresses or prefixes (such as downstream
	// forwarders that carry many users) that max_lookups_per_client does
	// not apply to.
	LookupQuotaExempt []string `toml:"lookup_quota_exempt"`
	// TLS is how DoH and DoT upstreams and the whitelist resolver connect;
	// their own tls tables override it key by key.
	TLS ClientTLS `toml:"tls"`
}

// ClientTLS is a tls table for connections DNSieve makes: to DoH and DoT
// upstreams and the whitelist resolver.
type ClientTLS struct {
	tlspolicy.Settings
	// VerifyCertificates checks the server's certificate chain and host
	// name. Unset means true.
	VerifyCertificates *bool `toml:"verify_certificates,omitempty"`
	// CertSHA256 pins the server's certificate: the SHA-256 of its DER
	// encoding must equal one entry. It is checked whether or not
	// VerifyCertificates is on; with it off, the pin is the only check, which
	// is how a self-signed server is trusted. An empty list set in a more
	// specific table turns off a pin it would inherit.
	CertSHA256 []string `toml:"cert_sha256,omitempty"`
}

// Verify reports whether the certificate chain and host name are checked.
func (t ClientTLS) Verify() bool {
	return t.VerifyCertificates == nil || *t.VerifyCertificates
}

// Inherit returns t with every key it leaves unset taken from base.
func (t ClientTLS) Inherit(base ClientTLS) ClientTLS {
	t.Settings = t.Settings.Inherit(base.Settings)
	if t.VerifyCertificates == nil {
		t.VerifyCertificates = base.VerifyCertificates
	}
	if t.CertSHA256 == nil {
		t.CertSHA256 = base.CertSHA256
	}
	return t
}

// Pins parses CertSHA256.
func (t ClientTLS) Pins() ([][sha256.Size]byte, error) {
	var pins [][sha256.Size]byte
	var errs []error
	for i, s := range t.CertSHA256 {
		pin, err := tlspolicy.ParseFingerprint(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("cert_sha256[%d]: %w", i, err))
			continue
		}
		pins = append(pins, pin)
	}
	return pins, errors.Join(errs...)
}

func boolPtr(b bool) *bool { return &b }

// ListenerTLS is the certificate and TLS policy of the DoT and DoH
// listeners.
type ListenerTLS struct {
	CertFile   string `toml:"cert_file"`
	KeyFile    string `toml:"key_file"`
	CertBase64 string `toml:"cert_base64"`
	KeyBase64  string `toml:"key_base64"`
	// The TLS policy of both listeners; downstream.dot.tls and
	// downstream.doh.tls override it key by key.
	tlspolicy.Settings
}

// HasCert reports whether any TLS certificate source is configured.
func (t *ListenerTLS) HasCert() bool {
	return (t.CertFile != "" && t.KeyFile != "") || (t.CertBase64 != "" && t.KeyBase64 != "")
}

// DownstreamPlain configures the plain DNS (UDP/TCP) listener.
type DownstreamPlain struct {
	Enabled         bool     `toml:"enabled"`
	ListenAddresses []string `toml:"listen_addresses"`
	Port            int      `toml:"port"`
}

// DownstreamDoT configures the DNS-over-TLS listener.
type DownstreamDoT struct {
	Enabled         bool     `toml:"enabled"`
	ListenAddresses []string `toml:"listen_addresses"`
	Port            int      `toml:"port"`
	// TLS overrides downstream.tls for this listener, key by key.
	TLS *tlspolicy.Settings `toml:"tls,omitempty"`
}

// DownstreamDoH configures the DNS-over-HTTPS listener.
type DownstreamDoH struct {
	Enabled          bool     `toml:"enabled"`
	ListenAddresses  []string `toml:"listen_addresses"`
	Port             int      `toml:"port"`
	UsePlaintextHTTP bool     `toml:"use_plaintext_http"`
	// CORSAllowOrigins lists the web origins allowed to read DoH replies from
	// a browser script; empty sends no CORS headers. "*" allows any origin.
	CORSAllowOrigins []string `toml:"cors_allow_origins"`
	// Forwarded takes the client address of a request from a trusted
	// reverse proxy's header.
	Forwarded ForwardedConfig `toml:"forwarded"`
	// TLS overrides downstream.tls for this listener, key by key.
	TLS *tlspolicy.Settings `toml:"tls,omitempty"`
}

// Downstream groups all client-facing listener configurations.
type Downstream struct {
	// TLS is the certificate and TLS policy shared by the DoT and DoH
	// listeners.
	TLS   ListenerTLS     `toml:"tls"`
	Plain DownstreamPlain `toml:"plain"`
	DoT   DownstreamDoT   `toml:"dot"`
	DoH   DownstreamDoH   `toml:"doh"`
	// Limits caps the client connections the TCP, DoT and DoH listeners
	// hold open.
	Limits DownstreamLimits `toml:"limits"`
	// RateLimit caps the queries per second of one client.
	RateLimit RateLimitConfig `toml:"rate_limit"`
}

// CacheConfig holds cache settings.
type CacheConfig struct {
	Enabled    bool `toml:"enabled"`
	MaxEntries int  `toml:"max_entries"`
	// MaxEntryBytes is the largest answer, in wire bytes, that is cached; a
	// larger one is still sent to the client. 0 = no cap.
	MaxEntryBytes int `toml:"max_entry_bytes"`
	// MaxBytes is the total size of the cached answers, in wire bytes.
	// 0 = automatic (max_entries x AutoBytesPerEntry).
	MaxBytes int64 `toml:"max_bytes"`
	// BlockedTTL is how long a blocked reply is kept in the cache, in seconds.
	// 0 means blocked replies are not cached.
	BlockedTTL int `toml:"blocked_ttl"`
	// MinTTL is the minimum cache lifetime of an answer: it is kept for the
	// lowest of its record TTLs, but at least this long. 0 means no floor (an
	// answer whose lowest TTL is 0, or that has no records, is not cached).
	MinTTL int `toml:"min_ttl"`
	// ClientMinTTL is the minimum TTL of every record a client is given
	// (blocked replies excepted): each record gets max(upstream TTL, this).
	// 0 passes upstream TTLs through.
	ClientMinTTL int `toml:"client_min_ttl"`
	// ClientBlockedTTL is the TTL of a blocked reply's records and the TTL and
	// MINIMUM of its synthesized SOA, as the client sees them.
	ClientBlockedTTL int `toml:"client_blocked_ttl"`
	// NegativeMinTTL is the minimum negative-caching time a client is given
	// for NXDOMAIN and NODATA answers: the TTL of each authority-section SOA,
	// and for clients that did not ask for DNSSEC its MINIMUM, are raised to
	// it (RFC 2308). 0 leaves them as the domain owner set them.
	NegativeMinTTL int `toml:"negative_min_ttl"`
	// RenewPercent is the percentage of a cached entry's remaining TTL below
	// which a background refresh is triggered on the next client request.
	// It also controls when the upstream hostname resolver triggers a
	// background re-resolution (see upstream_settings.upstream_ttl).
	// 0 disables background refresh. Valid range: 0-99. Default: 10.
	RenewPercent int `toml:"renew_percent"`

	// ServeStale enables serving stale answers (RFC 8767): when no upstream
	// can give an answer, a recently expired cache entry is served instead
	// of SERVFAIL. Default: true.
	ServeStale bool `toml:"serve_stale"`
	// StaleMaxAge is how long after it expires an entry may still be served
	// stale, in seconds (the RFC 8767 maximum stale timer, suggested 1 to 3
	// days). Range: 1-604800. Default: 86400.
	StaleMaxAge int `toml:"stale_max_age"`
	// StaleTTL is the TTL of every record in a stale answer, in seconds. RFC
	// 8767 section 4 requires more than 0 and recommends 30. Range: 1-3600.
	StaleTTL int `toml:"stale_ttl"`
	// StaleRecheck is how long after a failed upstream lookup for a name its
	// stale answer is served without asking the upstreams again, in seconds
	// (the RFC 8767 failure recheck timer: no more often than every 30
	// seconds, and per RFC 2308 section 7 no more than 5 minutes). Range:
	// 1-300. Default: 30.
	StaleRecheck int `toml:"stale_recheck"`
	// StaleClientTimeoutMS is the RFC 8767 client response timer, in
	// milliseconds: when the upstreams have not answered this long after a
	// query arrived and a stale answer exists, the client gets the stale
	// answer while the lookup continues and its result is cached. RFC 8767
	// recommends 1800. 0 serves stale answers only when the upstreams fail.
	// Default: 1800.
	StaleClientTimeoutMS int `toml:"stale_client_timeout_ms"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	LogLevelStdout string `toml:"log_level_stdout"`
	LogLevelFile   string `toml:"log_level_file"`
	LogMaxSizeMB   int    `toml:"log_max_size_mb"`
	LogMaxBackups  int    `toml:"log_max_backups"`
	LogMaxAgeDays  int    `toml:"log_max_age_days"`
	SlowUpstreamMS int    `toml:"slow_upstream_ms"`
	// StatsInterval is how often, in seconds, the statistics report is
	// written to the log, besides at shutdown and on SIGUSR1. 0 disables the
	// periodic report.
	StatsInterval int `toml:"stats_interval"`
}

// WhitelistConfig holds settings for the domain whitelist, which bypasses
// all blocking upstreams and resolves using a dedicated non-blocking resolver.
// Domains are loaded from external list files specified by glob patterns.
//
// List file format (one domain per line):
//   - "example.com"      exact match only (subdomains NOT matched)
//   - "*.example.com"    matches example.com AND all subdomains
//   - Lines starting with # or ! are comments
//   - Hosts-file format auto-detected: "0.0.0.0 domain" or "127.0.0.1 domain"
type WhitelistConfig struct {
	Enabled          bool     `toml:"enabled"`
	ListFiles        []string `toml:"list_files"`
	ListTTL          int      `toml:"list_ttl"`
	ResolverAddress  string   `toml:"resolver_address"`
	ResolverProtocol string   `toml:"resolver_protocol"`
	// TLS overrides upstream_settings.tls for the resolver, key by key.
	TLS *ClientTLS `toml:"tls,omitempty"`
}

// BlacklistConfig holds settings for the domain blacklist, which blocks
// domains locally without querying upstream servers. Blocked domains return
// the same response as upstream-detected blocks (configured via [blocking]).
//
// List file format is identical to whitelist (see WhitelistConfig).
//
// Note: blacklisting is not the primary purpose of this program. It is
// provided for cases where you need to block specific domains that are not
// covered by upstream filtering. Large blocklists are not officially
// supported; consider a dedicated tool like Pi-hole for comprehensive
// DNS-level ad blocking.
type BlacklistConfig struct {
	Enabled   bool     `toml:"enabled"`
	ListFiles []string `toml:"list_files"`
	ListTTL   int      `toml:"list_ttl"`
}

// PaddingConfig controls EDNS(0) Padding option handling (RFC 7830 / RFC 8467).
// The server always accepts and strips incoming client padding from queries
// regardless of this setting, and echoes padding back to clients that request
// it over TCP-based (encrypted) transports.
type PaddingConfig struct {
	// UpstreamPadding, when true, adds RFC 8467 block-length padding (128-byte
	// blocks) to queries forwarded to encrypted upstreams (DoT, DoH). Padding
	// is never added to plain UDP upstreams per RFC 7830. Enabled by default.
	UpstreamPadding bool `toml:"upstream_padding"`
}

// PrivacyConfig holds privacy-related settings for EDNS0 option handling.
type PrivacyConfig struct {
	ECS     ECSConfig     `toml:"ecs"`
	Cookies CookiesConfig `toml:"cookies"`
	NSID    NSIDConfig    `toml:"nsid"`
	Padding PaddingConfig `toml:"padding"`
}

// ECSConfig controls EDNS Client Subnet (RFC 7871) handling.
// Mode options:
//   - "strip"      : Remove ECS from all forwarded queries (best for privacy).
//   - "forward"    : Forward client ECS verbatim to upstreams.
//   - "substitute" : Replace client ECS with the configured subnet.
type ECSConfig struct {
	Mode   string `toml:"mode"`
	Subnet string `toml:"subnet"`
}

// CookiesConfig controls DNS Cookie (RFC 7873) handling.
// Mode options:
//   - "strip"       : Remove all cookies from forwarded queries and responses.
//   - "reoriginate" : Maintain per-upstream cookie state. Generate proxy's own
//     client cookie for each upstream. Strip client cookies
//     from downstream.
type CookiesConfig struct {
	Mode string `toml:"mode"`
}

// NSIDConfig controls Name Server Identifier (RFC 5001) handling.
// Mode options:
//   - "strip"      : Remove NSID from forwarded queries.
//   - "forward"    : Forward NSID requests to upstreams verbatim.
//   - "substitute" : Intercept NSID and return the proxy's own identifier.
type NSIDConfig struct {
	Mode  string `toml:"mode"`
	Value string `toml:"value"`
}

// TCPKeepaliveConfig controls TCP keepalive EDNS0 (RFC 7828) timeouts.
type TCPKeepaliveConfig struct {
	ClientTimeoutSec int `toml:"client_timeout_sec"`
}

// BlockingConfig controls how DNSieve responds to clients when an upstream
// DNS server signals that a domain is blocked.
type BlockingConfig struct {
	// Mode selects the DNS response style for blocked domains:
	// "null" (default), "nxdomain", "nodata", or "refused".
	// See the dnsmsg package BlockingMode* constants and
	// docs/configuration.md for the semantics of each mode.
	Mode string `toml:"mode"`
	// IPv4 and IPv6 are null mode's A and AAAA answers, e.g. a block page.
	IPv4 string `toml:"ipv4"`
	IPv6 string `toml:"ipv6"`
	// EDECode is the RFC 8914 Extended DNS Error code sent with each blocked
	// reply: 15 Blocked, 16 Censored, 17 Filtered, or 0 (default) for none.
	EDECode int `toml:"ede_code"`
	// EDEText is the EDE extra text; {source} names what made the block.
	// Empty sends the code without text.
	EDEText string `toml:"ede_text"`
	// AllTypes applies a block from the upstreams to every record type of
	// the name: once a lookup of A, AAAA or HTTPS is blocked, the name's
	// other types are answered as blocked from the cache, without asking
	// the upstreams, for cache.blocked_ttl. Needs the cache.
	AllTypes bool `toml:"block_all_types"`
	// WaitForSameName makes a lookup wait for one of another record type
	// of the same name already in flight, and take its block instead of
	// asking the upstreams. A name that is not blocked is then looked up
	// after it, adding that lookup's time.
	WaitForSameName bool `toml:"wait_for_same_name"`
}

// Reply returns the block reply b describes, for records with ttl. The
// addresses are validated; one that does not parse gives the default.
func (b BlockingConfig) Reply(ttl uint32) dnsmsg.BlockReply {
	v4, _ := netip.ParseAddr(b.IPv4)
	v6, _ := netip.ParseAddr(b.IPv6)
	return dnsmsg.BlockReply{
		Mode:    b.Mode,
		IPv4:    v4,
		IPv6:    v6,
		EDECode: uint16(b.EDECode), //nolint:gosec // validated: 0, 15, 16 or 17
		EDEText: b.EDEText,
		TTL:     ttl,
	}
}

// DDRConfig controls Discovery of Designated Resolvers (RFC 9461/9462).
type DDRConfig struct {
	Enabled bool `toml:"enabled"`
}

// LocalZonesConfig controls the special-use and locally served names
// DNSieve answers itself, without asking any upstream (RFC 6303, RFC 6761,
// RFC 6762, RFC 7686, RFC 8375, RFC 9462, RFC 9665; see package localzone).
type LocalZonesConfig struct {
	Enabled bool `toml:"enabled"`
	// Exclude lists zones resolved normally instead (RFC 6303 section 3:
	// the behaviour can be disabled per zone).
	Exclude []string `toml:"exclude"`
}

// Config is the top-level DNSieve configuration.
type Config struct {
	Upstream         []UpstreamServer    `toml:"upstream"`
	UpstreamSettings UpstreamSettings    `toml:"upstream_settings"`
	Downstream       Downstream          `toml:"downstream"`
	Cache            CacheConfig         `toml:"cache"`
	Blocking         BlockingConfig      `toml:"blocking"`
	Logging          LoggingConfig       `toml:"logging"`
	Whitelist        WhitelistConfig     `toml:"whitelist"`
	Blacklist        BlacklistConfig     `toml:"blacklist"`
	Privacy          PrivacyConfig       `toml:"privacy"`
	TCPKeepalive     TCPKeepaliveConfig  `toml:"tcp_keepalive"`
	AccessControl    AccessControlConfig `toml:"access_control"`
	QueryHandling    QueryHandlingConfig `toml:"query_handling"`
	DDR              DDRConfig           `toml:"ddr"`
	LocalZones       LocalZonesConfig    `toml:"local_zones"`

	// deprecated lists the deprecated settings the loaded file sets and
	// unknown the settings it sets that DNSieve does not know; Validate warns
	// about each.
	deprecated []DeprecatedSetting
	unknown    []string
	// path is the file Load read the config from, "" for DefaultConfig.
	// validatePermissions checks it and the key file when they hold a
	// private key.
	path string
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Upstream: []UpstreamServer{
			{
				Address:      "https://dns.quad9.net/dns-query",
				Protocol:     "doh",
				BlockSignals: []string{"ede:15", "ede:16", "ede:17", "nxdomain_no_soa"},
			},
			{
				Address:      "https://security.cloudflare-dns.com/dns-query",
				Protocol:     "doh",
				BlockSignals: []string{"ede:15", "ede:16", "ede:17", "null_ip", "refused"},
			},
		},
		UpstreamSettings: UpstreamSettings{
			TimeoutMS:            2000,
			BootstrapDNS:         "9.9.9.9:53,149.112.112.112:53",
			BootstrapIPFamily:    "auto",
			UpstreamTTL:          -1,
			MaxIdleConns:         defaultMaxIdleConns,
			MaxConcurrentLookups: defaultMaxConcurrentLookups,
			MaxLookupsPerClient:  defaultMaxLookupsPerClient,
			TLS: ClientTLS{
				Settings:           tlspolicy.Settings{Profile: tlspolicy.DefaultProfile},
				VerifyCertificates: boolPtr(true),
			},
		},
		Downstream: Downstream{
			TLS: ListenerTLS{Settings: tlspolicy.Settings{Profile: tlspolicy.DefaultListenerProfile}},
			Plain: DownstreamPlain{
				Enabled:         true,
				ListenAddresses: []string{"0.0.0.0", "::"},
				Port:            5353,
			},
			DoT: DownstreamDoT{
				Enabled:         false,
				ListenAddresses: []string{"0.0.0.0", "::"},
				Port:            8853,
			},
			DoH: DownstreamDoH{
				Enabled:         false,
				ListenAddresses: []string{"0.0.0.0", "::"},
				Port:            4433,
				Forwarded:       DefaultForwarded(),
			},
			Limits: DownstreamLimits{
				MaxConnections:      defaultMaxConnections,
				MaxConnectionsPerIP: defaultMaxConnectionsPerIP,
			},
			RateLimit: DefaultRateLimit(),
		},
		Cache: CacheConfig{
			Enabled:          true,
			MaxEntries:       defaultMaxEntries,
			MaxEntryBytes:    defaultMaxEntryBytes,
			BlockedTTL:       86400,
			MinTTL:           60,
			ClientMinTTL:     0,
			ClientBlockedTTL: 86400,
			NegativeMinTTL:   600,
			RenewPercent:     10,
			// Serve-stale is on, with the timers RFC 8767 recommends (see
			// also applyServeStaleDefaults).
			ServeStale:           true,
			StaleMaxAge:          86400,
			StaleTTL:             30,
			StaleRecheck:         30,
			StaleClientTimeoutMS: 1800,
		},
		Blocking: BlockingConfig{
			Mode:     dnsmsg.BlockingModeNull,
			IPv4:     defaultBlockIPv4,
			IPv6:     defaultBlockIPv6,
			EDEText:  dnsmsg.DefaultBlockEDEText,
			AllTypes: true,
		},
		Logging: LoggingConfig{
			LogLevelStdout: "info",
			LogLevelFile:   "info",
			LogMaxSizeMB:   10,
			LogMaxBackups:  5,
			LogMaxAgeDays:  30,
			SlowUpstreamMS: 200,
		},
		Whitelist: WhitelistConfig{
			Enabled:          false,
			ResolverAddress:  "https://1.1.1.1/dns-query",
			ResolverProtocol: "doh",
		},
		Blacklist: BlacklistConfig{
			Enabled: false,
		},
		Privacy: PrivacyConfig{
			ECS: ECSConfig{
				Mode: "strip",
			},
			Cookies: CookiesConfig{
				Mode: "reoriginate",
			},
			NSID: NSIDConfig{
				Mode: "strip",
			},
			Padding: PaddingConfig{
				UpstreamPadding: true,
			},
		},
		TCPKeepalive: TCPKeepaliveConfig{
			ClientTimeoutSec: 120,
		},
		DDR: DDRConfig{
			Enabled: false,
		},
		LocalZones: LocalZonesConfig{
			Enabled: true,
		},
		AccessControl: AccessControlConfig{
			Allow: DefaultAccessControlAllow(),
		},
		QueryHandling: DefaultQueryHandling(),
	}
}

// customCfgFile is set via --cfgfile to override the platform default.
var customCfgFile string

// SetConfigFile overrides the default config file path.
func SetConfigFile(path string) {
	customCfgFile = path
}

// ConfigDir returns the platform-appropriate config directory.
// Linux/macOS: /etc/dnsieve/
// Windows:     <exe_dir>/config/
func ConfigDir() string {
	if customCfgFile != "" {
		return filepath.Dir(customCfgFile)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		return "/etc/dnsieve"
	}
	exe, err := os.Executable()
	if err != nil {
		return "config"
	}
	return filepath.Join(filepath.Dir(exe), "config")
}

// ConfigFilePath returns the platform-appropriate config file path.
// If SetConfigFile was called, returns that override.
// Linux/macOS: /etc/dnsieve/config.toml
// Windows:     <exe_dir>/config/config.toml
func ConfigFilePath() string {
	if customCfgFile != "" {
		return customCfgFile
	}
	return filepath.Join(ConfigDir(), "config.toml")
}

// Load reads the config file at the given path (or the platform default)
// and returns the parsed Config. Missing fields use defaults.
func Load(cfgFile string) (*Config, string, error) {
	if cfgFile != "" {
		SetConfigFile(cfgFile)
	}

	cfg := DefaultConfig()
	path := ConfigFilePath()

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, path, fmt.Errorf("config file not found: %s", path)
		}
		return nil, path, fmt.Errorf("read config %s: %w", path, err)
	}

	// A file's [[upstream]] list replaces the default one. Decoding into
	// the defaults would lay each of the file's upstreams over a default
	// upstream, which keeps every key the file leaves out (the default's
	// block_signals, or its address next to servers).
	defaultUpstreams := cfg.Upstream
	cfg.Upstream = nil
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(cfg)
	if err != nil {
		return nil, path, fmt.Errorf("parse config %s: %w", path, err)
	}
	if !md.IsDefined("upstream") {
		cfg.Upstream = defaultUpstreams
	}
	cfg.deprecated = deprecatedKeysSet(md.Undecoded())
	cfg.unknown = unknownKeys(md.Undecoded())
	cfg.path = path

	applyDefaults(cfg)
	applyServeStaleDefaults(cfg, md)
	return cfg, path, nil
}

// unknownKeys returns the settings in a config file that DNSieve does not
// know (the keys the decoder left undecoded), each named once and at its
// topmost unknown level: an unknown table, not every key inside it.
// Deprecated settings are left out, since they have a warning of their own.
func unknownKeys(undecoded []toml.Key) []string {
	skip := map[string]bool{}
	for _, s := range DeprecatedSettings {
		skip[s.Key] = true
	}
	var out []string
next:
	for _, k := range undecoded {
		// The decoder lists a table before the keys inside it.
		for i := 1; i <= len(k); i++ {
			if skip[k[:i].String()] {
				continue next
			}
		}
		name := k.String()
		skip[name] = true
		out = append(out, name)
	}
	return out
}

// GenerateDefaultConfig writes the default configuration file to the
// platform-appropriate location. It creates the directory if needed.
// Returns the path where the file was written.
func GenerateDefaultConfig(cfgFile string) (string, error) {
	if cfgFile != "" {
		SetConfigFile(cfgFile)
	}
	path := ConfigFilePath()
	dir := filepath.Dir(path)

	if err := os.MkdirAll(dir, 0750); err != nil {
		return "", fmt.Errorf("create config directory %s: %w", dir, err)
	}

	// 0600: the file is where downstream.tls.key_base64 (a private key) and
	// internal resolver addresses go, so other local users must not read it.
	if err := os.WriteFile(path, []byte(DefaultConfigContent()), 0600); err != nil {
		return "", fmt.Errorf("write config file %s: %w", path, err)
	}
	return path, nil
}

// ConfigFileExists reports whether the config file exists at the given
// or default path.
func ConfigFileExists(cfgFile string) bool {
	if cfgFile != "" {
		_, err := os.Stat(cfgFile)
		return err == nil
	}
	_, err := os.Stat(ConfigFilePath())
	return err == nil
}

// PromptGenerateConfig asks the user (on stdin) whether to generate a
// default config file at the given path. Returns true if generated.
func PromptGenerateConfig(cfgFile string) bool {
	path := ConfigFilePath()
	if cfgFile != "" {
		path = cfgFile
	}

	fmt.Fprintf(os.Stderr, "Config file not found: %s\n", path)
	fmt.Fprint(os.Stderr, "Would you like to generate a default config file? [Y/n] ")

	scanner := bufio.NewScanner(os.Stdin)
	if scanner.Scan() {
		answer := strings.TrimSpace(strings.ToLower(scanner.Text()))
		if answer == "" || answer == "y" || answer == "yes" {
			generated, err := GenerateDefaultConfig(cfgFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ERROR | Failed to generate config: %v\n", err)
				return false
			}
			fmt.Fprintf(os.Stderr, "\nDefault config file generated: %s\n", generated)
			fmt.Fprintln(os.Stderr, "Please review and adjust the configuration, then run DNSieve again.")
			return true
		}
	}
	return false
}

// Validate checks config values for common mistakes and returns a list
// of warnings (non-fatal) and errors (fatal). Errors prevent startup.
func (c *Config) Validate() (warnings []string, errors []string) {
	if len(c.Upstream) == 0 {
		errors = append(errors, "no upstream DNS servers configured; add at least one [[upstream]] entry")
	}

	if !c.Downstream.Plain.Enabled && !c.Downstream.DoT.Enabled && !c.Downstream.DoH.Enabled {
		errors = append(errors, "no downstream listeners enabled; enable at least one of: plain, dot, doh")
	}

	// Order matters: it determines the order warnings and errors are reported.
	for _, validate := range []func() ([]string, []string){
		c.validateUpstreams,
		c.validateTLS,
		c.validateTLSPolicies,
		c.validateCache,
		c.validateLogging,
		c.validateDownstreamPorts,
		c.validateWhitelist,
		c.validateBlacklist,
		c.validateBlocking,
		c.validatePrivacy,
		c.validateLocalZones,
		c.validateAccessControl,
		c.validateQueryHandling,
		c.validateRateLimit,
		c.validateForwarded,
		c.validatePermissions,
		c.validateSettingNames,
	} {
		w, e := validate()
		warnings = append(warnings, w...)
		errors = append(errors, e...)
	}

	return warnings, errors
}

// splitJoined returns the errors an errors.Join result holds, or err alone.
func splitJoined(err error) []error {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}

// labelErrs returns each error err holds as "label: error".
func labelErrs(label string, err error) []string {
	if err == nil {
		return nil
	}
	var out []string
	for _, e := range splitJoined(err) {
		out = append(out, fmt.Sprintf("%s: %v", label, e))
	}
	return out
}

// maxUpstreamNameLen bounds an upstream name, which is sent in the EDE text
// of every blocked reply.
const maxUpstreamNameLen = 64

func validateUpstreamName(label string, u *UpstreamServer) []string {
	name := strings.TrimSpace(u.Name)
	switch {
	case u.Name != "" && name == "":
		return []string{fmt.Sprintf("%s: name is blank; remove it to use the host", label)}
	case len(name) > maxUpstreamNameLen:
		return []string{fmt.Sprintf("%s: name is %d bytes, must be at most %d", label, len(name), maxUpstreamNameLen)}
	case !utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0:
		return []string{fmt.Sprintf("%s: name %q must be valid UTF-8 without control characters", label, name)}
	}
	return nil
}

// validateBlockSignals reports every invalid entry of upstream i's
// block_signals as an error, and signals likely to block names the upstream
// did not mean to block as warnings.
func validateBlockSignals(label string, u *UpstreamServer) (warnings []string, errs []string) {
	signals, err := u.ParseBlockSignals()
	if err != nil {
		return nil, labelErrs(label, err)
	}
	for _, w := range signals.Warnings() {
		warnings = append(warnings, fmt.Sprintf("%s: %s", label, w))
	}
	return warnings, nil
}

// validateEndpoint checks the address and protocol of one server of an
// upstream, named by label.
func validateEndpoint(label string, e *UpstreamServer) []string {
	var errs []string
	if e.Address == "" {
		errs = append(errs, strings.TrimSpace(label)+": address is empty")
	}
	if e.Protocol != "doh" && e.Protocol != "dot" && e.Protocol != "udp" {
		errs = append(errs, fmt.Sprintf("%s: unsupported protocol %q (use doh, dot, or udp)", label, e.Protocol))
	}
	return errs
}

// endpointKey is s's address compared case-insensitively where DNS names
// are: all of it, except the path and query of a DoH URL, which may hold a
// case-sensitive account ID.
func endpointKey(s UpstreamEndpoint) string {
	if s.Protocol == "doh" {
		if u, err := url.Parse(s.Address); err == nil {
			u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
			return u.String()
		}
		return s.Address
	}
	return strings.ToLower(s.Address)
}

// validateServers checks the servers list of upstream i: the upstream sets
// no address or protocol of its own, and no server is listed twice.
func validateServers(i int, u *UpstreamServer) (warnings []string, errs []string) {
	label := upstreamLabel(i, u)
	if u.Address != "" || u.Protocol != "" {
		errs = append(errs, label+": address and protocol go in each entry of servers, not on the upstream")
	}
	if len(u.Servers) > maxUpstreamServers {
		errs = append(errs, fmt.Sprintf("%s: %d servers, at most %d", label, len(u.Servers), maxUpstreamServers))
	}
	seen := map[string]bool{}
	for j, s := range u.Servers {
		key := s.Protocol + " " + endpointKey(s)
		if seen[key] {
			warnings = append(warnings, endpointLabel(i, j, u)+": listed twice in this upstream")
		}
		seen[key] = true
	}
	return warnings, errs
}

func (c *Config) validateUpstreams() (warnings []string, errors []string) {
	hasPlainDNS := false
	for i := range c.Upstream {
		u := &c.Upstream[i]
		label := upstreamLabel(i, u)
		if len(u.Servers) > 0 {
			w, e := validateServers(i, u)
			warnings = append(warnings, w...)
			errors = append(errors, e...)
		}
		for j, e := range u.Endpoints() {
			errors = append(errors, validateEndpoint(endpointLabel(i, j, u), &e)...)
			if e.Protocol == "udp" {
				hasPlainDNS = true
			}
		}
		switch u.Strategy {
		case "", StrategyFailover, StrategyRoundRobin, StrategyRandom, StrategyFastest:
		default:
			errors = append(errors, fmt.Sprintf("%s: unsupported strategy %q (use failover, round_robin, random, or fastest)", label, u.Strategy))
		}
		if u.Strategy != "" && len(u.Servers) < 2 {
			warnings = append(warnings, label+": strategy has no effect with a single server")
		}
		errors = append(errors, validateUpstreamName(label, u)...)
		w, e := validateBlockSignals(label, u)
		warnings = append(warnings, w...)
		errors = append(errors, e...)
	}

	if hasPlainDNS {
		warnings = append(warnings, "Plain DNS (udp) upstream is unencrypted, queries can be intercepted")
	}

	if c.UpstreamSettings.MaxIdleConns < 0 {
		errors = append(errors, fmt.Sprintf("upstream_settings.max_idle_conns=%d is invalid, must be >= 0", c.UpstreamSettings.MaxIdleConns))
	}
	if c.UpstreamSettings.MaxIdleConns > 4096 {
		warnings = append(warnings, fmt.Sprintf("upstream_settings.max_idle_conns=%d is very high; each idle connection holds a socket per upstream", c.UpstreamSettings.MaxIdleConns))
	}

	switch n := c.UpstreamSettings.MaxConcurrentLookups; {
	case n < 0:
		errors = append(errors, fmt.Sprintf("upstream_settings.max_concurrent_lookups=%d is invalid, must be >= 0 (0 = no limit)", n))
	case n > 0 && n < 16:
		warnings = append(warnings, fmt.Sprintf("upstream_settings.max_concurrent_lookups=%d is very low; an ordinary burst of cache misses may get SERVFAIL", n))
	}

	if c.UpstreamSettings.TimeoutMS < 100 {
		warnings = append(warnings, fmt.Sprintf("Upstream timeout_ms=%d is very low, consider at least 500ms", c.UpstreamSettings.TimeoutMS))
	}

	if len(c.Upstream) > 3 {
		warnings = append(warnings, fmt.Sprintf("%d upstreams configured, more than 3 may slow down startup and DNS resolution", len(c.Upstream)))
	}

	switch c.UpstreamSettings.BootstrapIPFamily {
	case "", "auto", "ipv4", "ipv6":
		// valid
	default:
		errors = append(errors, fmt.Sprintf(
			"upstream_settings.bootstrap_ip_family: invalid value %q (must be \"auto\", \"ipv4\", or \"ipv6\")",
			c.UpstreamSettings.BootstrapIPFamily,
		))
	}

	const maxUpstreamTTL = 1<<31 - 1 // math.MaxInt32, prevents Duration overflow
	ri := c.UpstreamSettings.UpstreamTTL
	if ri < -1 {
		errors = append(errors, "upstream_settings.upstream_ttl must be -1 (disabled), 0 (TTL-based), or 1-2147483647 (seconds interval)")
	} else if ri > maxUpstreamTTL {
		errors = append(errors, fmt.Sprintf(
			"upstream_settings.upstream_ttl=%d exceeds maximum %d (approximately 68 years)",
			ri, maxUpstreamTTL,
		))
	}

	return warnings, errors
}

// MaxRecordTTL is the largest TTL a record may carry (RFC 2181 section 8).
const MaxRecordTTL = 1<<31 - 1

// validateCache checks cache configuration for invalid values.
func (c *Config) validateCache() (warnings []string, errors []string) {
	if c.Cache.RenewPercent < 0 || c.Cache.RenewPercent > 99 {
		errors = append(errors, fmt.Sprintf("cache renew_percent=%d is invalid, must be 0 (disabled) to 99", c.Cache.RenewPercent))
	}
	if c.Cache.MaxEntries < 0 {
		errors = append(errors, fmt.Sprintf("cache max_entries=%d is invalid, must be >= 0", c.Cache.MaxEntries))
	}
	// A record TTL is an unsigned 32-bit field, of which RFC 2181 section 8
	// allows only the low 31 bits; a cache lifetime longer than any record
	// could carry is no more useful (and the seconds-to-Duration conversion
	// must not overflow).
	for _, f := range []struct {
		name string
		v    int
	}{
		{"blocked_ttl", c.Cache.BlockedTTL},
		{"min_ttl", c.Cache.MinTTL},
		{"client_min_ttl", c.Cache.ClientMinTTL},
		{"client_blocked_ttl", c.Cache.ClientBlockedTTL},
		{"negative_min_ttl", c.Cache.NegativeMinTTL},
	} {
		if f.v < 0 || f.v > MaxRecordTTL {
			errors = append(errors, fmt.Sprintf("cache %s=%d is invalid, must be 0 to %d", f.name, f.v, MaxRecordTTL))
		}
	}
	w, e := c.validateServeStale()
	return append(warnings, w...), append(errors, e...)
}

// Serve-stale limits (RFC 8767).
const (
	// MaxStaleMaxAge caps cache.stale_max_age at 7 days: section 5 suggests
	// 1 to 3 days, and section 6 mentions up to a week.
	MaxStaleMaxAge = 604800
	// MaxStaleTTL caps cache.stale_ttl. Section 6 explains the short stale
	// TTL: clients come back soon and see the fresh answer once the
	// upstreams recover.
	MaxStaleTTL = 3600
	// MaxStaleRecheck caps cache.stale_recheck at 5 minutes (section 6,
	// citing RFC 2308 section 7).
	MaxStaleRecheck = 300
	// minRecommendedStaleRecheck is section 5's "no more frequently than
	// every 30 seconds".
	minRecommendedStaleRecheck = 30
)

// validateServeStale checks the serve-stale settings. They are checked even
// when serve_stale is off, so a mistake shows before it is turned on.
func (c *Config) validateServeStale() (warnings []string, errors []string) {
	cc := c.Cache
	if cc.StaleMaxAge < 1 || cc.StaleMaxAge > MaxStaleMaxAge {
		errors = append(errors, fmt.Sprintf("cache stale_max_age=%d is invalid, must be 1 to %d", cc.StaleMaxAge, MaxStaleMaxAge))
	}
	// RFC 8767 section 4: the TTL of a stale record MUST be greater than 0.
	if cc.StaleTTL < 1 || cc.StaleTTL > MaxStaleTTL {
		errors = append(errors, fmt.Sprintf("cache stale_ttl=%d is invalid, must be 1 to %d (RFC 8767 requires more than 0)", cc.StaleTTL, MaxStaleTTL))
	}
	switch {
	case cc.StaleRecheck < 1 || cc.StaleRecheck > MaxStaleRecheck:
		errors = append(errors, fmt.Sprintf("cache stale_recheck=%d is invalid, must be 1 to %d", cc.StaleRecheck, MaxStaleRecheck))
	case cc.StaleRecheck < minRecommendedStaleRecheck:
		warnings = append(warnings, fmt.Sprintf("cache stale_recheck=%d is below the %d seconds RFC 8767 recommends; failing upstreams will be retried more often", cc.StaleRecheck, minRecommendedStaleRecheck))
	}
	if cc.StaleClientTimeoutMS < 0 {
		errors = append(errors, fmt.Sprintf("cache stale_client_timeout_ms=%d is invalid, must be >= 0 (0 = off)", cc.StaleClientTimeoutMS))
	} else if cc.ServeStale && cc.StaleClientTimeoutMS > 0 && cc.StaleClientTimeoutMS >= c.UpstreamSettings.TimeoutMS {
		warnings = append(warnings, fmt.Sprintf("cache stale_client_timeout_ms=%d is not below upstream_settings.timeout_ms=%d, so it never fires before the upstreams time out", cc.StaleClientTimeoutMS, c.UpstreamSettings.TimeoutMS))
	}
	if cc.ServeStale && !cc.Enabled {
		warnings = append(warnings, "cache serve_stale=true has no effect while cache enabled=false")
	}
	return warnings, errors
}

// validateLogging checks logging configuration for invalid values.
func (c *Config) validateLogging() (warnings []string, errors []string) {
	validModes := map[string]bool{
		"json": true, "debug": true, "info": true,
		"warn": true, "error": true, "off": true, "": true,
	}
	if !validModes[c.Logging.LogLevelStdout] {
		errors = append(errors, fmt.Sprintf("logging log_level_stdout=%q is invalid, must be json, debug, info, warn, error, or off", c.Logging.LogLevelStdout))
	}
	if !validModes[c.Logging.LogLevelFile] {
		errors = append(errors, fmt.Sprintf("logging log_level_file=%q is invalid, must be json, debug, info, warn, error, or off", c.Logging.LogLevelFile))
	}
	if c.Logging.SlowUpstreamMS < 0 {
		warnings = append(warnings, fmt.Sprintf("logging slow_upstream_ms=%d is negative, treated as disabled (0)", c.Logging.SlowUpstreamMS))
	}
	if c.Logging.StatsInterval < 0 {
		warnings = append(warnings, fmt.Sprintf("logging stats_interval=%d is negative, treated as disabled (0)", c.Logging.StatsInterval))
	}
	if c.Logging.LogMaxSizeMB < 0 {
		errors = append(errors, fmt.Sprintf("logging log_max_size_mb=%d is invalid, must be >= 0", c.Logging.LogMaxSizeMB))
	}
	return warnings, errors
}

// validateDownstreamPorts checks that listener port numbers and addresses are valid.
func (c *Config) validateDownstreamPorts() (warnings []string, errors []string) {
	d := &c.Downstream
	errors = append(errors, validateListener("plain", d.Plain.Enabled, d.Plain.Port, d.Plain.ListenAddresses)...)
	errors = append(errors, validateListener("dot", d.DoT.Enabled, d.DoT.Port, d.DoT.ListenAddresses)...)
	errors = append(errors, validateListener("doh", d.DoH.Enabled, d.DoH.Port, d.DoH.ListenAddresses)...)
	return warnings, errors
}

// validateListener checks one downstream listener's port and bind addresses.
// name is the listener label used in messages ("plain", "dot", "doh").
// Disabled listeners are not checked.
func validateListener(name string, enabled bool, port int, addrs []string) []string {
	const maxPort = 65535
	if !enabled {
		return nil
	}
	var errors []string
	if port > maxPort {
		errors = append(errors, fmt.Sprintf("downstream %s port=%d is out of range, must be 1-65535", name, port))
	}
	if len(addrs) == 0 {
		errors = append(errors, fmt.Sprintf("downstream %s: listen_addresses must contain at least one address", name))
	}
	return errors
}

func (c *Config) validateTLS() (warnings []string, errors []string) {
	if c.Downstream.DoT.Enabled && !c.Downstream.TLS.HasCert() {
		errors = append(errors, "DoT listener needs a certificate in [downstream.tls]: cert_file and key_file, or cert_base64 and key_base64")
	}

	if c.Downstream.DoH.Enabled && !c.Downstream.DoH.UsePlaintextHTTP && !c.Downstream.TLS.HasCert() {
		errors = append(errors, "DoH listener needs a certificate in [downstream.tls], or use_plaintext_http = true behind a reverse proxy")
	}

	if c.Downstream.DoH.Enabled && c.Downstream.DoH.UsePlaintextHTTP {
		warnings = append(warnings, "Downstream DoH is running over plain HTTP without TLS, ensure a reverse proxy handles TLS termination")
	}

	return warnings, errors
}

// validateWhitelist checks whitelist configuration for potential issues.
func (c *Config) validateWhitelist() (warnings []string, errors []string) {
	if !c.Whitelist.Enabled {
		return nil, nil
	}
	if len(c.Whitelist.ListFiles) == 0 {
		warnings = append(warnings, "Whitelist is enabled but list_files is not configured; whitelist will have no effect until list files are specified")
	}
	if c.Whitelist.ListTTL < 0 {
		warnings = append(warnings, fmt.Sprintf("whitelist.list_ttl=%d is negative, treated as disabled (0)", c.Whitelist.ListTTL))
	}
	switch c.Whitelist.ResolverProtocol {
	case "", "doh", "dot", "udp":
		// valid (empty defaults to doh)
	default:
		errors = append(errors, fmt.Sprintf("whitelist.resolver_protocol=%q is invalid, must be doh, dot, or udp", c.Whitelist.ResolverProtocol))
	}
	return warnings, errors
}

// validateBlacklist checks blacklist configuration for potential issues.
func (c *Config) validateBlacklist() (warnings []string, errors []string) {
	if !c.Blacklist.Enabled {
		return nil, nil
	}
	if len(c.Blacklist.ListFiles) == 0 {
		warnings = append(warnings, "Blacklist is enabled but list_files is not configured; blacklist will have no effect until list files are specified")
	}
	if c.Blacklist.ListTTL < 0 {
		warnings = append(warnings, fmt.Sprintf("blacklist.list_ttl=%d is negative, treated as disabled (0)", c.Blacklist.ListTTL))
	}
	return warnings, errors
}

// validateBlocking checks blocking configuration for invalid values.
func (c *Config) validateBlocking() (warnings []string, errors []string) {
	switch c.Blocking.Mode {
	case dnsmsg.BlockingModeNull, dnsmsg.BlockingModeNXDomain, dnsmsg.BlockingModeNODATA, dnsmsg.BlockingModeRefused:
		// valid modes
	case "":
		// empty is corrected by applyDefaults
	default:
		errors = append(errors, fmt.Sprintf("blocking.mode=%q is invalid, must be null, nxdomain, nodata, or refused", c.Blocking.Mode))
	}
	if c.Blocking.Mode == dnsmsg.BlockingModeRefused {
		warnings = append(warnings, "blocking.mode=\"refused\" may cause clients to fall back to another DNS resolver, bypassing the proxy")
	}
	if c.Blocking.WaitForSameName && !c.Cache.Enabled {
		warnings = append(warnings, "blocking.wait_for_same_name has no effect with the cache disabled")
	}
	w, e := c.Blocking.validateReply()
	return append(warnings, w...), append(errors, e...)
}

// Defaults of the null mode answers.
const (
	defaultBlockIPv4 = "0.0.0.0"
	defaultBlockIPv6 = "::"
)

// maxEDETextLen bounds blocking.ede_text, which goes into every blocked reply.
const maxEDETextLen = 128

// validateReply checks the answer addresses and the EDE settings. An empty
// address is corrected by applyDefaults.
func (b BlockingConfig) validateReply() (warnings []string, errors []string) {
	nullMode := b.Mode == "" || b.Mode == dnsmsg.BlockingModeNull
	for _, a := range []struct {
		key, val, def string
		ok            func(netip.Addr) bool
	}{
		{"ipv4", b.IPv4, defaultBlockIPv4, netip.Addr.Is4},
		{"ipv6", b.IPv6, defaultBlockIPv6, func(a netip.Addr) bool { return a.Is6() && !a.Is4In6() && a.Zone() == "" }},
	} {
		if a.val == "" {
			continue
		}
		if addr, err := netip.ParseAddr(a.val); err != nil || !a.ok(addr) {
			errors = append(errors, fmt.Sprintf("blocking.%s=%q is not an %s address", a.key, a.val, strings.ToUpper(a.key[:2])+a.key[2:]))
		} else if !nullMode && a.val != a.def {
			warnings = append(warnings, fmt.Sprintf("blocking.%s has no effect with mode=%q; it is the answer of null mode", a.key, b.Mode))
		}
	}

	switch b.EDECode {
	case 0:
		if b.EDEText != dnsmsg.DefaultBlockEDEText && b.EDEText != "" {
			warnings = append(warnings, "blocking.ede_text has no effect with ede_code = 0 (no EDE)")
		}
		return warnings, errors
	case 15, 16, 17: // RFC 8914 s4.16-4.18: Blocked, Censored, Filtered
	default:
		errors = append(errors, fmt.Sprintf("blocking.ede_code=%d is invalid, must be 0 (none), 15 (Blocked), 16 (Censored) or 17 (Filtered)", b.EDECode))
	}
	if msg := checkEDEText(b.EDEText); msg != "" {
		errors = append(errors, "blocking.ede_text "+msg)
	}
	return warnings, errors
}

// checkEDEText reports what is wrong with an ede_text, or "".
func checkEDEText(s string) string {
	switch {
	case len(s) > maxEDETextLen:
		return fmt.Sprintf("is %d bytes, must be at most %d", len(s), maxEDETextLen)
	case !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0:
		return "must be valid UTF-8 without control characters"
	case strings.ContainsAny(strings.ReplaceAll(s, "{source}", ""), "{}"):
		return "may contain no braces except the {source} placeholder"
	}
	return ""
}

// validatePrivacy checks privacy and EDNS0 option configuration.
func (c *Config) validatePrivacy() (warnings []string, errors []string) {
	switch c.Privacy.ECS.Mode {
	case "strip", "forward", "substitute":
	default:
		errors = append(errors, fmt.Sprintf("privacy.ecs.mode=%q is invalid, must be strip, forward, or substitute", c.Privacy.ECS.Mode))
	}
	if c.Privacy.ECS.Mode == "substitute" && c.Privacy.ECS.Subnet == "" {
		errors = append(errors, "privacy.ecs.mode is \"substitute\" but no subnet is configured")
	}
	if c.Privacy.ECS.Mode == "substitute" && c.Privacy.ECS.Subnet != "" {
		warnings = append(warnings, checkSubstituteSubnet(c.Privacy.ECS.Subnet)...)
	}
	if c.Privacy.ECS.Mode == "forward" {
		warnings = append(warnings, "privacy.ecs.mode=\"forward\" sends client subnet information to upstream servers, which may reduce privacy")
	}

	switch c.Privacy.Cookies.Mode {
	case "strip", "reoriginate":
	default:
		errors = append(errors, fmt.Sprintf("privacy.cookies.mode=%q is invalid, must be strip or reoriginate", c.Privacy.Cookies.Mode))
	}

	switch c.Privacy.NSID.Mode {
	case "strip", "forward", "substitute":
	default:
		errors = append(errors, fmt.Sprintf("privacy.nsid.mode=%q is invalid, must be strip, forward, or substitute", c.Privacy.NSID.Mode))
	}
	if c.Privacy.NSID.Mode == "substitute" && c.Privacy.NSID.Value == "" {
		warnings = append(warnings, "privacy.nsid.mode is \"substitute\" but no value is configured, will return empty NSID")
	}

	if c.TCPKeepalive.ClientTimeoutSec < 0 {
		errors = append(errors, fmt.Sprintf("tcp_keepalive.client_timeout_sec=%d is invalid, must be >= 0", c.TCPKeepalive.ClientTimeoutSec))
	}
	return warnings, errors
}

// validateLocalZones warns about an excluded zone that is not one DNSieve
// answers itself: the exclusion does nothing, and is likely a typo.
func (c *Config) validateLocalZones() (warnings []string, errors []string) {
	for _, z := range c.LocalZones.Exclude {
		if !localzone.Known(z) {
			warnings = append(warnings, fmt.Sprintf("local_zones.exclude: %q is not a locally served zone; it has no effect (see docs/configuration.md#local-zones)", z))
		}
	}
	return warnings, nil
}

// validateSettingNames warns about each deprecated or unknown setting the
// loaded file sets.
func (c *Config) validateSettingNames() (warnings []string, errors []string) {
	for _, d := range c.deprecated {
		warnings = append(warnings, d.warning())
	}
	for _, k := range c.unknown {
		warnings = append(warnings, "Unknown setting: "+k)
	}
	return warnings, nil
}

// applyDefaults fills in zero-valued fields with sensible defaults.
func applyDefaults(cfg *Config) {
	applyUpstreamDefaults(cfg)
	applyCacheDefaults(cfg)
	applyBlockingDefaults(cfg)
	applyLoggingDefaults(cfg)
	applyDownstreamDefaults(cfg)
	applyWhitelistDefaults(cfg)
	applyPrivacyDefaults(cfg)
	applyTCPKeepaliveDefaults(cfg)
	applyQueryHandlingDefaults(cfg)
}

func applyUpstreamDefaults(cfg *Config) {
	if cfg.UpstreamSettings.TimeoutMS <= 0 {
		cfg.UpstreamSettings.TimeoutMS = 2000
	}
}

func applyCacheDefaults(cfg *Config) {
	if cfg.Cache.MaxEntries <= 0 {
		cfg.Cache.MaxEntries = defaultMaxEntries
	}
	// TTL settings are not filled in here: 0 is a valid value for each, and
	// an omitted key keeps its DefaultConfig value.
}

// applyServeStaleDefaults turns off a serve-stale default that cannot work
// with the rest of the file, so nobody is warned about a setting they did
// not write: serve-stale without a cache, and a client response timer that
// the upstream timeout would always beat. A value the file sets is kept, and
// checked by validateServeStale.
func applyServeStaleDefaults(cfg *Config, md toml.MetaData) {
	if !cfg.Cache.Enabled && !md.IsDefined("cache", "serve_stale") {
		cfg.Cache.ServeStale = false
	}
	if cfg.Cache.StaleClientTimeoutMS >= cfg.UpstreamSettings.TimeoutMS && !md.IsDefined("cache", "stale_client_timeout_ms") {
		cfg.Cache.StaleClientTimeoutMS = 0
	}
}

func applyBlockingDefaults(cfg *Config) {
	if cfg.Blocking.Mode == "" {
		cfg.Blocking.Mode = dnsmsg.BlockingModeNull
	}
	if cfg.Blocking.IPv4 == "" {
		cfg.Blocking.IPv4 = defaultBlockIPv4
	}
	if cfg.Blocking.IPv6 == "" {
		cfg.Blocking.IPv6 = defaultBlockIPv6
	}
}

func applyLoggingDefaults(cfg *Config) {
	if cfg.Logging.LogMaxSizeMB <= 0 {
		cfg.Logging.LogMaxSizeMB = 10
	}
	if cfg.Logging.LogMaxBackups <= 0 {
		cfg.Logging.LogMaxBackups = 5
	}
	if cfg.Logging.LogMaxAgeDays <= 0 {
		cfg.Logging.LogMaxAgeDays = 30
	}
	if cfg.Logging.LogLevelStdout == "" {
		cfg.Logging.LogLevelStdout = "info"
	}
	if cfg.Logging.LogLevelFile == "" {
		cfg.Logging.LogLevelFile = "info"
	}
}

// defaultListenAddresses returns the addresses used when listen_addresses is
// empty or omitted from the config file. It returns a fresh slice per call so
// the three listeners never share one backing array.
func defaultListenAddresses() []string {
	return []string{"0.0.0.0", "::"}
}

func applyDownstreamDefaults(cfg *Config) {
	d := &cfg.Downstream
	applyListenerDefaults(&d.Plain.ListenAddresses, &d.Plain.Port, 5353)
	applyListenerDefaults(&d.DoT.ListenAddresses, &d.DoT.Port, 8853)
	applyListenerDefaults(&d.DoH.ListenAddresses, &d.DoH.Port, 4433)
}

// applyListenerDefaults fills in the default bind addresses and port for one
// downstream listener when they are unset.
func applyListenerDefaults(addrs *[]string, port *int, defaultPort int) {
	if len(*addrs) == 0 {
		*addrs = defaultListenAddresses()
	}
	if *port <= 0 {
		*port = defaultPort
	}
}

func applyWhitelistDefaults(cfg *Config) {
	if cfg.Whitelist.ResolverAddress == "" {
		cfg.Whitelist.ResolverAddress = "https://1.1.1.1/dns-query"
	}
	if cfg.Whitelist.ResolverProtocol == "" {
		cfg.Whitelist.ResolverProtocol = "doh"
	}
}

func applyPrivacyDefaults(cfg *Config) {
	if cfg.Privacy.ECS.Mode == "" {
		cfg.Privacy.ECS.Mode = "strip"
	}
	if cfg.Privacy.Cookies.Mode == "" {
		cfg.Privacy.Cookies.Mode = "reoriginate"
	}
	if cfg.Privacy.NSID.Mode == "" {
		cfg.Privacy.NSID.Mode = "strip"
	}
}

func applyTCPKeepaliveDefaults(cfg *Config) {
	if cfg.TCPKeepalive.ClientTimeoutSec <= 0 {
		cfg.TCPKeepalive.ClientTimeoutSec = 120
	}
	if cfg.UpstreamSettings.MaxIdleConns <= 0 {
		cfg.UpstreamSettings.MaxIdleConns = defaultMaxIdleConns
	}

}

// DefaultConfigContent returns the content of the default configuration file
// with a short comment on each setting (docs/configuration.md has the detail).
// A setting at its DefaultConfig value is commented out as "#key = value", with
// no space after the "#"; notes and examples have one. Only a setting that
// differs from its default is active. Table headers stay active, so a key
// takes effect once uncommented.
func DefaultConfigContent() string {
	return `# DNSieve - DNS Filtering Proxy Configuration
# Each setting has a short note here. docs/configuration.md explains every
# setting in full, in the same order as this file.
#
# Default config location:
#   Linux/macOS: /etc/dnsieve/config.toml
#   Windows:     <exe_dir>/config/config.toml
#   Docker:      /app/config/config.toml
#
# Override with: dnsieve --cfgfile /path/to/config.toml


# =============================================================================
# Upstream DNS Servers
# =============================================================================
# All upstreams are asked at once; if any of them blocks a name, the client
# gets the blocked reply. protocol: "doh", "dot" or "udp" (unencrypted).
# More than 3 upstreams may slow lookups down.
#
# block_signals: the replies from this upstream that mean "blocked", e.g.
# null_ip, nxdomain_no_soa, refused, ede:17, ip:<addr|cidr>, cname:<domain>.
# Omitted = "default". Join with "+" to require all.
# Full list: docs/configuration.md#block-signals-block_signals
# See what an upstream sends with: dnsieve --speed <domain>
#
# tls overrides [upstream_settings.tls] for one upstream, e.g.
#   tls = { profile = "pqc" }
#
# The two upstreams below are used while this file sets none. Setting any
# [[upstream]] replaces both, so uncomment the ones to keep as well.

#[[upstream]]
#address = "https://dns.quad9.net/dns-query"
#protocol = "doh"
#block_signals = ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]

#[[upstream]]
#address = "https://security.cloudflare-dns.com/dns-query"
#protocol = "doh"
#block_signals = ["ede:15", "ede:16", "ede:17", "null_ip", "refused"]

# Examples of additional upstreams:
# [[upstream]]
# address = "https://dns.adguard-dns.com/dns-query"
# protocol = "doh"
# block_signals = ["ede:15", "ede:16", "ede:17", "null_ip"]
# tls = { profile = "pqc" }   # post-quantum key exchange or no connection
#
# [[upstream]]
# address = "dns.quad9.net:853"
# protocol = "dot"
# block_signals = ["ede:15", "ede:16", "ede:17", "nxdomain_no_soa"]
#
# [[upstream]]
# address = "abc123.dns.nextdns.io:853"
# protocol = "dot"
# block_signals = ["ede:15", "ede:16", "ede:17", "null_ip"]
# name = "NextDNS"   # shown to clients instead of the address (which has your ID)
#
# [[upstream]]
# address = "9.9.9.9:53"
# protocol = "udp"
#
# Several servers of one provider, counted as one upstream; each query goes
# to one of them. strategy: failover, round_robin, random or fastest. Group
# only servers with the same filtering.
# See docs/configuration.md#several-servers-for-one-provider-servers-strategy
# [[upstream]]
# name = "Cloudflare"
# strategy = "failover"
# block_signals = ["ede:15", "ede:16", "ede:17", "null_ip", "refused"]
# servers = [
#   { address = "https://security.cloudflare-dns.com/dns-query", protocol = "doh" },
#   { address = "security.cloudflare-dns.com:853", protocol = "dot" },
# ]
#
# A server with a self-signed certificate: match its SHA-256 fingerprint
# instead (openssl x509 -in cert.pem -noout -fingerprint -sha256).
# [[upstream]]
# address = "https://192.168.1.10/dns-query"
# protocol = "doh"
# tls = { verify_certificates = false, cert_sha256 = ["EA:0F:F2:E6:F1:BF:1A:82:2D:2E:F2:06:85:E5:7C:7E:84:0E:FE:2A:4E:C8:C7:0B:55:18:71:8B:0A:73:D0:41"] }


# =============================================================================
# Upstream Settings
# =============================================================================
# See docs/configuration.md#upstream-settings

[upstream_settings]
# Milliseconds to wait for the upstreams on a cache miss. A block is returned
# at once; an allowed answer waits for every upstream, up to this long.
#timeout_ms = 2000

# Resolvers for the DoH/DoT upstream host names: comma-separated IP:port,
# asked in parallel. "" = the system resolver.
#bootstrap_dns = "9.9.9.9:53,149.112.112.112:53"

# Address family of those lookups: "ipv4", "ipv6" or "auto" (races both, and
# can pick a family the host cannot reach). Default is "auto".
bootstrap_ip_family = "ipv4"

# Re-resolve upstream host names: -1 = never (startup only), 0 = by record
# TTL, N = every N seconds.
#upstream_ttl = -1

# Connections kept per DoT/DoH upstream; a ceiling, idle ones close after 30 s.
# 128 suits about 100 clients; use 256 or more for hundreds.
#max_idle_conns = 128

# Upstream lookups in flight at once. Over it, a cache miss gets a stale
# answer or SERVFAIL. 0 = no limit.
#max_concurrent_lookups = 4096

# Lookups one client may hold once 75% of max_concurrent_lookups are in use.
# 0 = no per-client share.
#max_lookups_per_client = 1024

# Clients exempt from that share (a downstream DNS server, a NAT gateway):
# addresses or CIDR prefixes.
# lookup_quota_exempt = ["10.0.0.53", "10.1.0.0/24"]
#lookup_quota_exempt = []

# TLS for DoH/DoT upstreams and the whitelist resolver.
# profile: pqc (TLS 1.3, post-quantum only), modern (TLS 1.3, post-quantum
# preferred), legacy (TLS 1.2 and 1.3) or all (includes weak options).
# verify_certificates checks the chain and host name; cert_sha256 (optional)
# pins certificate fingerprints. See docs/configuration.md#tls-profiles
[upstream_settings.tls]
#profile = "modern"
#verify_certificates = true


# =============================================================================
# Downstream Listeners
# =============================================================================
# See docs/configuration.md#downstream-listeners

# Certificate and TLS policy of the DoT and DoH listeners, as file paths or
# base64 PEM. See docs/configuration.md#listener-certificate
[downstream.tls]
# cert_file = "/etc/dnsieve/cert.pem"
# key_file = "/etc/dnsieve/key.pem"
# cert_base64 = ""
# key_base64 = ""

# pqc, modern, legacy (default; also takes TLS 1.2 clients) or all.
#profile = "legacy"

[downstream.plain]
#enabled = true
#listen_addresses = ["0.0.0.0", "::"]
# 5353 needs no privileges; the standard port is 53.
#port = 5353

[downstream.dot]
#enabled = false
#listen_addresses = ["0.0.0.0", "::"]
# The standard DoT port is 853.
#port = 8853

# Override [downstream.tls] for this listener only, e.g. TLS 1.3 clients only:
# [downstream.dot.tls]
# profile = "modern"

[downstream.doh]
#enabled = false
#listen_addresses = ["0.0.0.0", "::"]
# The standard DoH port is 443.
#port = 4433

# Serve plain HTTP, for a reverse proxy that handles TLS. No certificate needed.
#use_plaintext_http = false

# Web origins allowed to query from a browser script (CORS), e.g.
# ["https://dash.example.com"]. Empty = none; "*" = any (not recommended).
#cors_allow_origins = []

# On requests from trusted_proxies, take the client address from the header
# below (for access_control, limits and logs). The proxy itself must be in
# access_control.allow. See docs/configuration.md#doh-behind-a-reverse-proxy
[downstream.doh.forwarded]
#enabled = true
# "X-Forwarded-For", "Forwarded" (RFC 7239) or "X-Real-IP".
#header = "X-Forwarded-For"
# Proxy addresses or CIDR prefixes; also exempt from max_connections_per_ip.
#trusted_proxies = ["127.0.0.0/8", "::1/128"]

# Override [downstream.tls] for this listener only:
# [downstream.doh.tls]
# profile = "pqc"

# Open TCP, DoT and DoH client connections; a new one over a limit is closed.
# 0 = no limit. max_connections is capped at 75% of the file-descriptor limit.
# See docs/configuration.md#connection-limits-downstreamlimits
[downstream.limits]
#max_connections = 65536
# Per client address; keep it generous for NAT gateways and forwarders.
#max_connections_per_ip = 4096

# Queries per second per client, counted apart for UDP and for TCP/DoT/DoH.
# 0 = no limit. See docs/configuration.md#rate-limit-downstreamrate_limit
[downstream.rate_limit]
#queries_per_second = 5000
# Short bursts above the rate. 0 = queries_per_second.
#burst = 10000
# Addresses counted as one client; 32 and 64 = one host.
#ipv4_prefix = 32
#ipv6_prefix = 64
# Over the limit, UDP queries are dropped but every Nth gets a truncated reply
# so real clients retry over TCP. 0 = drop all. TCP/DoT/DoH get REFUSED.
#udp_truncate_every = 2
# Never limited.
#exempt = ["127.0.0.0/8", "::1/128"]


# =============================================================================
# TCP Keepalive (RFC 7828)
# =============================================================================
[tcp_keepalive]
# Idle timeout of client TCP, DoT and DoH connections, in seconds; also
# advertised to clients.
#client_timeout_sec = 120


# =============================================================================
# Client Access Control
# =============================================================================
# Clients DNSieve answers, as addresses or CIDR prefixes; others are dropped
# (UDP) or disconnected. The default is loopback, private and link-local.
# ["0.0.0.0/0", "::/0"] = everyone (an open resolver; not recommended).
# See docs/configuration.md#access-control-access_control
[access_control]
#allow = [
#  "127.0.0.0/8",
#  "10.0.0.0/8",
#  "172.16.0.0/12",
#  "192.168.0.0/16",
#  "169.254.0.0/16",
#  "::1/128",
#  "fc00::/7",
#  "fe80::/10",
#]


# =============================================================================
# Blocking Mode
# =============================================================================
# How a blocked name is answered. See docs/configuration.md#blocking-mode

[blocking]
#   "null"     - 0.0.0.0 / :: (default; clients fail at once, no retries)
#   "nxdomain" - NXDOMAIN
#   "nodata"   - empty NOERROR
#   "refused"  - REFUSED (some clients then switch to another resolver)
#mode = "null"

# The "null" mode answers, e.g. the address of a block page.
#ipv4 = "0.0.0.0"
#ipv6 = "::"

# Extended DNS Error (RFC 8914) on blocked replies: 0 = none, 15 Blocked,
# 16 Censored, 17 Filtered. {source} = the upstream or "local-blacklist".
#ede_code = 0
#ede_text = "Blocked ({source})"

# Once a name is blocked for A, AAAA or HTTPS, answer its other types as
# blocked from the cache too. Needs the cache.
#block_all_types = true

# Hold lookups of a name's other types until the first one is answered:
# fewer upstream queries for blocked names, some added latency for others.
#wait_for_same_name = false


# =============================================================================
# Whitelist
# =============================================================================
# Names in these lists resolve through a separate, non-filtering resolver and
# skip the blocking upstreams. One domain per line: "example.com" (exact) or
# "*.example.com" (with subdomains); hosts-file lines also work.
# See docs/configuration.md#whitelist

[whitelist]
#enabled = false

# Files or glob patterns. On Windows, use forward slashes.
# list_files = ["/etc/dnsieve/whitelist/*.list"]
# list_files = ["C:/dnsieve/lists/whitelist.txt"]   # Windows example
#list_files = []

# Reload changed files every N seconds. 0 = off.
#list_ttl = 0

# Resolver for whitelisted names (default: Cloudflare, unfiltered).
#resolver_address = "https://1.1.1.1/dns-query"
#resolver_protocol = "doh"

# TLS for the resolver; overrides [upstream_settings.tls] key by key.
# [whitelist.tls]
# profile = "modern"


# =============================================================================
# Blacklist
# =============================================================================
# Names in these lists are blocked locally, answered as [blocking] sets. Same
# file format as the whitelist. Meant for a few extra names, not large
# ad-block lists. See docs/configuration.md#blacklist

[blacklist]
#enabled = false

# list_files = ["/etc/dnsieve/blacklist/*.list"]
# list_files = ["C:/dnsieve/lists/blacklist.txt"]   # Windows example
#list_files = []

# Reload changed files every N seconds. 0 = off.
#list_ttl = 0


# =============================================================================
# Query Handling
# =============================================================================
# See docs/configuration.md#query-handling
[query_handling]
# ANY queries (RFC 8482): "minimal" (one HINFO record, nothing sent upstream),
# "minimal_udp" (minimal over UDP only) or "forward".
#any_queries = "minimal"
# TTL of that HINFO record, in seconds.
#any_ttl = 3600

# Drop records an upstream answer should not hold (off the CNAME chain, out of
# zone, unreferenced) before caching. DNSSEC data stays valid.
#scrub_responses = true


# =============================================================================
# Local Zones (RFC 6303 / RFC 6761)
# =============================================================================
# Answer names reserved for local use (localhost, test, invalid, home.arpa,
# private reverse lookups and more) locally instead of asking upstream.
# exclude: zones to send upstream anyway, e.g. ["168.192.in-addr.arpa"] when
# a LAN router answers those. See docs/configuration.md#local-zones
[local_zones]
#enabled = true
#exclude = []


# =============================================================================
# Discovery of Designated Resolvers (RFC 9461 / RFC 9462)
# =============================================================================
# Answer _dns.resolver.arpa SVCB queries with this server's DoT/DoH endpoints,
# so clients can switch to encrypted DNS on their own.

[ddr]
#enabled = false


# =============================================================================
# Cache Settings
# =============================================================================
# In-memory cache of upstream answers, about 500-1500 bytes per entry
# (10,000 entries = 5-15 MB). See docs/caching.md

[cache]
#enabled = true

# Entries kept; when full, rarely used ones are evicted.
#max_entries = 10000

# Largest answer cached, in bytes; larger ones are sent but not kept.
# 0 = no cap.
#max_entry_bytes = 16384

# Total bytes of cached answers. 0 = max_entries x 4096.
#max_bytes = 0

# Seconds a blocked reply is cached. 0 = not cached.
#blocked_ttl = 86400

# Minimum seconds an answer is cached. 0 = no minimum.
#min_ttl = 60

# Minimum record TTL sent to clients. 0 = upstream TTLs as-is.
#client_min_ttl = 0

# TTL clients get for a blocked reply, in seconds.
#client_blocked_ttl = 86400

# Minimum TTL of NXDOMAIN/NODATA answers for clients. 0 = as the zone sets it.
#negative_min_ttl = 600

# Refresh an entry in the background when this % of its TTL remains
# (0-99, 0 = off). Also paces upstream_settings.upstream_ttl refreshes.
#renew_percent = 10

# Serve recently expired answers when every upstream fails (RFC 8767).
# See docs/caching.md#serve-stale-rfc-8767
#serve_stale = true

# Seconds after expiry an entry can still be served stale (1-604800).
#stale_max_age = 86400

# TTL of the records in a stale answer, in seconds.
#stale_ttl = 30

# Seconds to serve a name stale after a failed lookup before asking the
# upstreams again (1-300).
#stale_recheck = 30

# Milliseconds to wait for the upstreams before answering stale while the
# lookup carries on. 0 = only when the upstreams fail.
#stale_client_timeout_ms = 1800


# =============================================================================
# Privacy Settings
# =============================================================================
# EDNS options passed between clients and upstreams.
# See docs/configuration.md#privacy-edns0-options

[privacy.ecs]
# Client Subnet (RFC 7871): "strip", "forward" or "substitute" (send subnet).
#mode = "strip"

# For "substitute": your network's public /24 (IPv4) or /56 (IPv6).
# subnet = "1.2.3.0/24"

[privacy.cookies]
# DNS Cookies (RFC 7873): "reoriginate" (own cookies per upstream) or "strip".
#mode = "reoriginate"

[privacy.nsid]
# Name Server Identifier (RFC 5001): "strip", "forward" or "substitute"
# (answer with value).
#mode = "strip"

# value = "dnsieve-proxy-01"

[privacy.padding]
# Pad queries to DoT/DoH upstreams (RFC 7830 / RFC 8467) against size
# fingerprinting. Padding clients ask for is always sent.
#upstream_padding = true


# =============================================================================
# Logging
# =============================================================================
# Logs go to stdout and a file (Linux/macOS: /var/log/dnsieve/, Windows:
# <exe_dir>/log/, Docker: /app/log/; change with --logdir).
# See docs/logging.md

[logging]
# json, debug, info, warn, error or off. json is structured, at info level.
#log_level_stdout = "info"

# Same values, for the log file.
#log_level_file = "info"

# Rotate the file at this size (MB); keep this many old files, this many days.
#log_max_size_mb = 10
#log_max_backups = 5
#log_max_age_days = 30

# Log upstream answers slower than this many milliseconds as WARN. 0 = off.
#slow_upstream_ms = 200

# Write a statistics report every N seconds. It is also written at shutdown
# and on SIGUSR1 (not on Windows). 0 = only then.
#stats_interval = 0
`
}

// checkSubstituteSubnet returns warnings for an ECS substitute subnet that
// will not work as intended. They are warnings, not errors, so an existing
// configuration keeps starting.
func checkSubstituteSubnet(subnet string) []string {
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return []string{fmt.Sprintf("privacy.ecs.subnet=%q is not a valid CIDR prefix; no ECS option will be sent", subnet)}
	}
	if prefix.Bits() > 0 && !dnsmsg.IsPublicUnicast(prefix.Masked().Addr()) {
		return []string{fmt.Sprintf("privacy.ecs.subnet=%q is not publicly routable; some upstreams refuse it", subnet)}
	}
	return nil
}
