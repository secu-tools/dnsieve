// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

// Package app provides the CLI entry point, version banner, config
// generation, service management, speed testing, and server dispatch
// for DNSieve.
package app

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/server"
	"github.com/secu-tools/dnsieve/internal/service"
	"github.com/secu-tools/dnsieve/internal/speed"
	"github.com/secu-tools/dnsieve/internal/tlspolicy"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// version, commit, and buildNumber are set via ldflags at build time:
//
//	-X github.com/secu-tools/dnsieve/internal/app.version=1.0.0
//	-X github.com/secu-tools/dnsieve/internal/app.commit=abc1234
//	-X github.com/secu-tools/dnsieve/internal/app.buildNumber=42
var (
	version     = "1.0.0"
	commit      = "dev"
	buildNumber = "0"
	buildMode   = "" // "docker" when running in container
)

// isRunningInDocker reports whether the process is running inside a Docker
// container. It checks the buildMode ldflags value first (set to "docker" in
// the Dockerfile), then falls back to the well-known /.dockerenv sentinel
// file that Docker creates in every container.
func isRunningInDocker() bool {
	if buildMode == "docker" {
		return true
	}
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

func fullVersion() string {
	return fmt.Sprintf("%s.%s", version, buildNumber)
}

// resolveCommitLabel returns the short commit hash, falling back to
// runtime/debug.ReadBuildInfo for go-install builds.
func resolveCommitLabel() string {
	if commit != "dev" && commit != "" {
		return commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	// If installed via go install @vX.Y.Z, use the module version
	if info.Main.Version != "" && info.Main.Version != "(devel)" {
		return "Go"
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 7 {
			return s.Value[:7]
		}
	}
	return "dev"
}

// resolveVersion returns the version string for display. If built via
// go install @vX.Y.Z, uses the module version from BuildInfo.
func resolveVersion() string {
	if commit != "dev" && commit != "" {
		return fullVersion()
	}
	info, ok := debug.ReadBuildInfo()
	if ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return fullVersion()
}

// versionTag returns the version with optional build mode suffix.
func versionTag() string {
	if buildMode != "" {
		return buildMode
	}
	return resolveCommitLabel()
}

func versionString() string {
	return fmt.Sprintf(
		"DNSieve - DNS Filtering Proxy - %s (%s)\n"+
			"Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)\n"+
			"Github Repository: https://github.com/secu-tools/dnsieve",
		resolveVersion(), versionTag())
}

// patchSpeedArg normalises os.Args before flag.Parse so that a bare
// --speed (or -speed) with no following value is accepted: the stdlib flag
// package requires string flags to always have a value, so an empty string
// (meaning "use built-in default domains") is inserted when the flag is
// bare. Inline (--speed=x) and separated (--speed x) values are left alone.
func patchSpeedArg() {
	for i := 1; i < len(os.Args); i++ {
		arg := os.Args[i]
		if strings.HasPrefix(arg, "--speed=") || strings.HasPrefix(arg, "-speed=") {
			return // inline value present
		}
		if arg != "--speed" && arg != "-speed" {
			continue
		}
		// Bare flag found. Check whether the next token is a plain value.
		next := i + 1
		if next < len(os.Args) && !strings.HasPrefix(os.Args[next], "-") {
			return // next token is the value (e.g. "google.com,example.com")
		}
		// Insert an empty string so the flag package sees --speed "".
		patched := make([]string, 0, len(os.Args)+1)
		patched = append(patched, os.Args[:next]...)
		patched = append(patched, "")
		patched = append(patched, os.Args[next:]...)
		os.Args = patched
		return
	}
}

// Run is the main entry point called from main.go.
func Run() {
	cfgFile := flag.String("cfgfile", "", "Custom config file path")
	logDir := flag.String("logdir", "", "Custom log directory path")
	showVersion := flag.Bool("version", false, "Show version and exit")
	installSvc := flag.Bool("install", false, "Install as system service")
	uninstallSvc := flag.Bool("uninstall", false, "Uninstall system service")
	speedTest := flag.String("speed", "", "Test upstream DNS speed; omit value for built-in domains or supply `domains` as a comma-separated list, each optionally with record types (example.com/TXT+NS; default A+AAAA)")
	// svcname is an internal flag embedded in the binary path by the Windows
	// service installer.  It is not shown in --help output but must be
	// defined here so flag.Parse() does not reject it.
	svcName := flag.String("svcname", "", "")
	// patchSpeedArg must run before flag.Parse. The stdlib flag package
	// requires every string flag to have a value; a bare --speed with no
	// argument would otherwise cause flag.Parse to exit with an error.
	patchSpeedArg()
	flag.Parse()

	// When started by the Windows Service Control Manager, hand off to the
	// SCM handler immediately before any interactive output.
	if maybeRunAsWindowsService(*svcName, *cfgFile, *logDir) {
		return
	}

	if *showVersion {
		fmt.Println(versionString())
		os.Exit(0)
	}

	// Handle service install/uninstall (independent of config)
	if *installSvc || *uninstallSvc {
		handleService(*installSvc, *cfgFile, *logDir)
		return
	}

	// Override log directory before anything else
	if *logDir != "" {
		if err := logging.SetLogDir(*logDir); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR | Failed to set log directory: %v\n", err)
			os.Exit(1)
		}
	}

	// Handle speed test mode (may need config for upstream list)
	if *speedTest != "" || isSpeedFlag() {
		handleSpeedTest(*cfgFile, *speedTest)
		return
	}

	// Check if config exists; if not, auto-generate in Docker or prompt interactively.
	if !config.ConfigFileExists(*cfgFile) {
		if isRunningInDocker() {
			generated, err := config.GenerateDefaultConfig(*cfgFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ERROR | Failed to generate default config: %v\n", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "INFO  | No config found. Generated default config: %s\n", generated)
			fmt.Fprintln(os.Stderr, "INFO  | Mount a config volume to customise settings on next start.")
		} else {
			if config.PromptGenerateConfig(*cfgFile) {
				os.Exit(0)
			}
			fmt.Fprintln(os.Stderr, "Cannot start without a config file.")
			os.Exit(1)
		}
	}

	// Load and validate config
	cfg, cfgPath, warnings := loadAndValidateConfig(*cfgFile)

	// Set up logging
	logr := setupLogging(cfg)
	defer logr.Close()

	// Emit startup banner. In JSON mode, emit as structured log events so that
	// JSON consumers receive only valid JSON on stdout. In text mode, print to
	// stderr before any other log output.
	if logr.IsStdoutJSONEnabled() {
		logr.Infof("DNSieve - DNS Filtering Proxy - %s (%s)", resolveVersion(), versionTag())
		logr.Infof("Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)")
		logr.Infof("https://github.com/secu-tools/dnsieve")
	} else {
		fmt.Fprintf(os.Stderr, "%s\n\n", versionString())
	}

	logr.Infof("Config loaded from: %s", filepath.ToSlash(cfgPath))
	for _, w := range warnings {
		logr.Warnf("%s", w)
	}
	if logging.UsingFallbackLogDir() {
		logr.Warnf("Using fallback log directory (default was not writable). Use --logdir to specify a custom location.")
	}

	logStartupInfo(cfg, logr)

	// Run startup speed test (logged at info level)
	speed.RunStartupTest(cfg, logr)

	// Start server
	if err := server.Run(cfg, logr); err != nil {
		logr.Fatalf("Server error: %v", err)
	}
}

func handleService(install bool, cfgFile, logDir string) {
	svcCfg := service.ServiceConfig{
		CfgFile: cfgFile,
		LogDir:  logDir,
	}
	var err error
	if install {
		err = service.Install(svcCfg)
	} else {
		err = service.Uninstall(svcCfg)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR | %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func loadAndValidateConfig(cfgFile string) (*config.Config, string, []string) {
	cfg, cfgPath, err := config.Load(cfgFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR | Failed to load config: %v\n", err)
		os.Exit(1)
	}

	warnings, errors := cfg.Validate()
	if reportConfigErrors(os.Stderr, warnings, errors) {
		os.Exit(1)
	}

	// Size the upstream connection pools before anything builds a client. The
	// startup speed test creates its own clients and runs before the server,
	// so applying this here keeps the measurement on the same footing as the
	// running proxy.
	upstream.SetMaxIdleConns(cfg.UpstreamSettings.MaxIdleConns)

	return cfg, cfgPath, warnings
}

// reportConfigErrors prints a config's errors and reports whether there
// were any. The warnings are printed first, since one about a deprecated or
// unknown setting often explains an error: an old [tls] table leaves the
// listeners without a certificate.
func reportConfigErrors(w io.Writer, warnings, errors []string) bool {
	if len(errors) == 0 {
		return false
	}
	for _, m := range warnings {
		fmt.Fprintf(w, "WARN  | %s\n", m)
	}
	for _, m := range errors {
		fmt.Fprintf(w, "ERROR | %s\n", m)
	}
	return true
}

// checkSpeedConfig runs the startup config checks for the speed test, so it
// never queries an upstream the server would refuse to use. It prints the
// warnings (the speed test has no log file) and any errors, and reports
// whether the test may run.
func checkSpeedConfig(w io.Writer, cfg *config.Config) bool {
	warnings, errors := cfg.Validate()
	if reportConfigErrors(w, warnings, errors) {
		return false
	}
	for _, m := range warnings {
		fmt.Fprintf(w, "WARN  | %s\n", m)
	}
	return true
}

func setupLogging(cfg *config.Config) *logging.Logger {
	logCfg := logging.Config{
		MaxSizeMB:  cfg.Logging.LogMaxSizeMB,
		MaxBackups: cfg.Logging.LogMaxBackups,
		MaxAgeDays: cfg.Logging.LogMaxAgeDays,
		StdoutMode: cfg.Logging.LogLevelStdout,
		FileMode:   cfg.Logging.LogLevelFile,
	}

	logr, err := logging.New("dnsieve.log", logCfg, "server")
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARN  | Failed to create log file, logging to stdout only: %v\n", err)
		fmt.Fprintln(os.Stderr, "       Specify --logdir to set a writable log directory.")
		logr = logging.NewStdoutOnly(logCfg, "server")
	}
	if logr.FilePath() != "" {
		logr.Infof("Logging to: %s", filepath.ToSlash(logr.FilePath()))
	}
	return logr
}

// endpointTLSInfo describes the TLS settings of upstream server e for the
// startup log; empty for udp.
func endpointTLSInfo(cfg *config.Config, e config.UpstreamServer) string {
	if e.Protocol == "udp" {
		return ""
	}
	t := cfg.UpstreamTLS(e)
	info := fmt.Sprintf(", tls=%s, verify_cert=%v", tlspolicy.ProfileName(t.Profile), t.Verify())
	if n := len(t.CertSHA256); n > 0 {
		info += fmt.Sprintf(", cert_sha256=%d", n)
	}
	return info
}

func logStartupInfo(cfg *config.Config, logr *logging.Logger) {
	logr.Infof("Upstreams: %d", len(cfg.Upstream))
	for i, u := range cfg.Upstream {
		sig, _ := u.ParseBlockSignals() // already checked by Validate
		name := ""
		if n := strings.TrimSpace(u.Name); n != "" {
			name = fmt.Sprintf(", name=%q", n)
		}
		eps := u.Endpoints()
		if len(u.Servers) == 0 {
			e := eps[0]
			logr.Infof("  [%d] %s (%s%s, block_signals=[%s]%s)", i, e.Address, e.Protocol, endpointTLSInfo(cfg, e), sig, name)
			continue
		}
		logr.Infof("  [%d] %d servers (strategy=%s, block_signals=[%s]%s)", i, len(eps), u.StrategyName(), sig, name)
		for _, e := range eps {
			logr.Infof("      %s (%s%s)", e.Address, e.Protocol, endpointTLSInfo(cfg, e))
		}
	}
	if cfg.UpstreamSettings.BootstrapDNS != "" {
		logr.Infof("Bootstrap DNS: %s", cfg.UpstreamSettings.BootstrapDNS)
	}
	if cfg.Downstream.Plain.Enabled {
		logr.Infof("Downstream plain DNS: %v port %d (UDP+TCP)", cfg.Downstream.Plain.ListenAddresses, cfg.Downstream.Plain.Port)
		if cfg.Downstream.Plain.Port == 5353 {
			logr.Warnf("Port 5353 is reserved for mDNS (RFC 6762) and may be in use by another service; this will cause a startup failure if already bound")
		} else if cfg.Downstream.Plain.Port != 53 {
			logr.Warnf("Port %d is non-standard, use port 53 for production (requires elevated privileges)", cfg.Downstream.Plain.Port)
		}
	}
	if cfg.Downstream.DoT.Enabled {
		logr.Infof("Downstream DoT: %v port %d", cfg.Downstream.DoT.ListenAddresses, cfg.Downstream.DoT.Port)
	}
	if cfg.Downstream.DoH.Enabled {
		proto := "HTTPS"
		if cfg.Downstream.DoH.UsePlaintextHTTP {
			proto = "HTTP (plaintext, no TLS)"
		}
		logr.Infof("Downstream DoH: %v port %d (%s)", cfg.Downstream.DoH.ListenAddresses, cfg.Downstream.DoH.Port, proto)
	}
	logr.Infof("Cache: enabled=%v, max_entries=%d, min_ttl=%ds, blocked_ttl=%ds, renew_percent=%d",
		cfg.Cache.Enabled, cfg.Cache.MaxEntries, cfg.Cache.MinTTL, cfg.Cache.BlockedTTL, cfg.Cache.RenewPercent)
	logr.Infof("Client TTLs: client_min_ttl=%ds, client_blocked_ttl=%ds, negative_min_ttl=%ds",
		cfg.Cache.ClientMinTTL, cfg.Cache.ClientBlockedTTL, cfg.Cache.NegativeMinTTL)
	if cfg.Logging.SlowUpstreamMS > 0 {
		logr.Debugf("Slow upstream threshold: %dms", cfg.Logging.SlowUpstreamMS)
	}
}

// isSpeedFlag reports whether --speed or -speed was present in os.Args,
// including the case where it was bare (no value). After patchSpeedArg runs,
// a bare --speed becomes --speed "", so flag.Lookup returns an empty string;
// this function handles that case by scanning the original args.
func isSpeedFlag() bool {
	for _, arg := range os.Args[1:] {
		if arg == "--speed" || arg == "-speed" {
			return true
		}
	}
	return false
}

// handleSpeedTest runs the speed test mode and exits.
func handleSpeedTest(cfgFile, domains string) {
	// If no config exists, offer to generate one first
	if !config.ConfigFileExists(cfgFile) {
		if config.PromptGenerateConfig(cfgFile) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "Cannot run speed test without a config file.")
		os.Exit(1)
	}

	cfg, _, err := config.Load(cfgFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR | Failed to load config: %v\n", err)
		os.Exit(1)
	}
	if !checkSpeedConfig(os.Stderr, cfg) {
		os.Exit(1)
	}

	var domainList []string
	for _, d := range strings.Split(domains, ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			domainList = append(domainList, d)
		}
	}

	if err := speed.RunInteractiveTest(cfg, domainList); err != nil {
		// One line per bad entry (ParseTargets joins them with errors.Join).
		errs := []error{err}
		if j, ok := err.(interface{ Unwrap() []error }); ok {
			errs = j.Unwrap()
		}
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "ERROR | --speed: %v\n", e)
		}
		os.Exit(1)
	}
}
