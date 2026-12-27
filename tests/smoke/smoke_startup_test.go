// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT

//go:build smoke

package smoke_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/testutil"
)

// TestSmoke_BinaryExists verifies the binary was built and is executable.
func TestSmoke_BinaryExists(t *testing.T) {
	info, err := os.Stat(dnsieveBinary)
	if err != nil {
		t.Fatalf("binary not found at %s: %v", dnsieveBinary, err)
	}
	if info.Size() == 0 {
		t.Fatal("binary is empty")
	}
	t.Logf("binary: %s (%d bytes)", dnsieveBinary, info.Size())
}

// TestSmoke_VersionFlag verifies that --version exits zero and prints a
// recognisable version banner.
func TestSmoke_VersionFlag(t *testing.T) {
	out, err := exec.Command(dnsieveBinary, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("--version exited with error: %v\noutput: %s", err, out)
	}
	output := strings.ToLower(string(out))
	if !strings.Contains(output, "dnsieve") {
		t.Errorf("--version output does not mention 'dnsieve': %s", out)
	}
	t.Logf("version output: %s", strings.TrimSpace(string(out)))
}

// localConfig is a config for the given plain listener port and plain DNS
// upstreams, which defaults to one that nothing answers on. Tests that use it
// need no internet access.
func localConfig(port int, upstreams ...string) string {
	if len(upstreams) == 0 {
		upstreams = []string{"127.0.0.1:9"}
	}
	var b strings.Builder
	for _, addr := range upstreams {
		fmt.Fprintf(&b, "[[upstream]]\naddress = %q\nprotocol = \"udp\"\n\n", addr)
	}
	fmt.Fprintf(&b, "[downstream.plain]\nenabled = true\nlisten_addresses = [\"127.0.0.1\"]\nport = %d\n", port)
	return b.String()
}

// process is a running DNSieve binary and its output.
type process struct {
	cmd    *exec.Cmd
	output *testutil.SyncBuffer
	done   chan struct{} // closed once it has exited, with err set
	err    error
}

// launch starts the binary with cfgPath, logging to dir, without waiting for
// it to be ready. It is killed when the test ends if it still runs.
func launch(t *testing.T, dir, cfgPath string) *process {
	t.Helper()
	p := &process{output: new(testutil.SyncBuffer), done: make(chan struct{})}
	p.cmd = exec.Command(dnsieveBinary, "--cfgfile", cfgPath, "--logdir", dir)
	p.cmd.Dir = dir
	p.cmd.Stdout, p.cmd.Stderr = p.output, p.output
	allowShutdownRequest(p.cmd)
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start binary: %v", err)
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.done
		if t.Failed() {
			t.Logf("output:\n%s", p.output)
		}
	})
	return p
}

// wait returns how the process exited, and fails the test if it is still
// running after timeout.
func (p *process) wait(t *testing.T, timeout time.Duration) error {
	t.Helper()
	select {
	case <-p.done:
		return p.err
	case <-time.After(timeout):
		t.Fatalf("still running after %v", timeout)
		return nil
	}
}

// wantLocalhost fails unless the process starts to answer on port within 10
// seconds. It answers localhost itself, without an upstream.
func (p *process) wantLocalhost(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for deadline := time.Now().Add(10 * time.Second); !testutil.WaitForDNS(addr, 200*time.Millisecond); {
		select {
		case <-p.done:
			t.Fatalf("exited instead of answering on port %d: %v", port, p.err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no DNS answer on port %d within 10s of the start", port)
		}
	}
	if resp := queryUDP(t, port, "localhost", dns.TypeA); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Errorf("localhost A: %v", resp)
	}
}

// TestSmoke_ConfigGeneration verifies that the binary offers to write a config
// file when there is none, and starts with the file it wrote. Only the listen
// address is changed, to one that is free and needs no privileges.
func TestSmoke_ConfigGeneration(t *testing.T) {
	dir := smokeTempDir(t)
	cfgPath := filepath.Join(dir, "new", "config.toml")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, dnsieveBinary, "--cfgfile", cfgPath, "--logdir", dir)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("y\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate config: %v\n%s", err, out)
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	if info, err := os.Stat(cfgPath); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Errorf("generated config has mode %v, want 0600: it may hold a private key", info.Mode().Perm())
	}

	port := findFreePort(t)
	const table = "\n[downstream.plain]\n"
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.Count(content, table) != 1 {
		t.Fatalf("generated config has no [downstream.plain] table:\n%s", content)
	}
	content = strings.Replace(content, table, fmt.Sprintf("%slisten_addresses = [\"127.0.0.1\"]\nport = %d\n", table, port), 1)
	launch(t, dir, writeConfig(t, dir, content)).wantLocalhost(t, port)
}

// TestSmoke_ShutdownAndRestart verifies that the binary stops cleanly when
// asked to, with exit code 0, and that it can be started again on the same port
// straight away.
func TestSmoke_ShutdownAndRestart(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, localConfig(port))
	for range 2 {
		p := launch(t, dir, cfgPath)
		p.wantLocalhost(t, port)
		if err := requestShutdown(p.cmd.Process); err != nil {
			t.Fatalf("request shutdown: %v", err)
		}
		if err := p.wait(t, 15*time.Second); err != nil {
			t.Fatalf("exit after a shutdown request: %v, want code 0", err)
		}
		if !strings.Contains(p.output.String(), "shutting down") {
			t.Error("the output does not mention the shutdown")
		}
	}
}

// TestSmoke_StartupErrors verifies that a problem that keeps DNSieve from
// working ends it with a non-zero exit code and a message that names it.
func TestSmoke_StartupErrors(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	taken := ln.Addr().(*net.TCPAddr).Port

	for _, tc := range []struct {
		name, config string
		want         string // in the output
	}{
		{"syntax", "not toml [[[\n", "Failed to load config"},
		{"invalid_value", strings.Replace(localConfig(findFreePort(t)), `"udp"`, `"carrier-pigeon"`, 1), `unsupported protocol "carrier-pigeon"`},
		{"port_in_use", localConfig(taken), fmt.Sprintf("bind TCP 127.0.0.1:%d", taken)},
		{"missing_certificate", localConfig(findFreePort(t)) + fmt.Sprintf(`
[downstream.dot]
enabled = true
listen_addresses = ["127.0.0.1"]
port = %d

[downstream.tls]
cert_file = "missing-cert.pem"
key_file = "missing-key.pem"
`, findFreePort(t)), "missing-cert.pem"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := smokeTempDir(t)
			p := launch(t, dir, writeConfig(t, dir, tc.config))
			if err := p.wait(t, 15*time.Second); err == nil {
				t.Error("exit code 0, want an error")
			}
			if out := p.output.String(); !strings.Contains(out, tc.want) {
				t.Errorf("the output does not contain %q", tc.want)
			}
		})
	}
}

// TestSmoke_ServesWhileUpstreamsAreSilent verifies that queries are answered
// right after the start even when no upstream replies to the startup speed
// test, which then takes many seconds.
func TestSmoke_ServesWhileUpstreamsAreSilent(t *testing.T) {
	dir := smokeTempDir(t)
	var upstreams []string
	for range 3 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("cannot listen on UDP: %v", err)
		}
		defer pc.Close()
		upstreams = append(upstreams, pc.LocalAddr().String())
	}
	port := findFreePort(t)
	launch(t, dir, writeConfig(t, dir, localConfig(port, upstreams...))).wantLocalhost(t, port)
}

// TestSmoke_MissingConfigExitsNonZero verifies that the binary exits with an
// error (non-zero) when given a non-existent config file path and stdin is
// closed (so it cannot prompt).
func TestSmoke_MissingConfigExitsNonZero(t *testing.T) {
	dir := smokeTempDir(t)
	cfgPath := filepath.Join(dir, "nonexistent.toml")

	cmd := exec.Command(dnsieveBinary, "--cfgfile", cfgPath)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader("n\n") // answer "no" to generate-config prompt
	out, err := cmd.CombinedOutput()

	if err == nil {
		t.Errorf("expected non-zero exit for missing config, but got nil error\noutput: %s", out)
	}
	t.Logf("missing config output: %s", strings.TrimSpace(string(out)))
}

// TestSmoke_UpstreamReachable verifies that the running binary can actually
// resolve a domain and return a non-SERVFAIL response. This test catches the
// failure mode where the binary starts successfully but cannot reach any
// upstream DNS server (e.g. bootstrap DNS blocked, misconfigured upstream
// addresses), which would cause every client query to receive SERVFAIL.
func TestSmoke_UpstreamReachable(t *testing.T) {
	dir := smokeTempDir(t)
	port := findFreePort(t)
	cfgPath := writeConfig(t, dir, minimalConfig(port))
	startBinary(t, cfgPath, port)

	resp := queryUDP(t, port, "example.com", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("upstream unreachable: DNS query returned %s (want NOERROR) -- "+
			"the binary started but cannot reach any upstream DNS server; "+
			"check network connectivity and bootstrap_dns config",
			dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Answer) == 0 {
		t.Fatal("upstream unreachable: NOERROR but no answer records -- upstream resolved but returned empty response")
	}
	t.Logf("upstream reachable: example.com A -> %d answer(s)", len(resp.Answer))
}

// TestSmoke_TwoInstancesDifferentConfigDirs starts two separate instances of
// the binary concurrently, each with its own configuration directory and port.
// This exercises the common multi-instance deployment scenario (e.g. one
// instance per network interface, or two differently-filtered resolvers) and
// confirms the instances do not interfere with each other.
func TestSmoke_TwoInstancesDifferentConfigDirs(t *testing.T) {
	base := smokeTempDir(t)

	dirA := filepath.Join(base, "instanceA")
	dirB := filepath.Join(base, "instanceB")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatalf("create instance dir %s: %v", d, err)
		}
	}

	portA := findFreePort(t)
	portB := findFreePort(t)

	cfgA := writeConfig(t, dirA, minimalConfig(portA))
	cfgB := writeConfig(t, dirB, minimalConfig(portB))

	// Start both instances; startBinary registers t.Cleanup to kill each one.
	startBinary(t, cfgA, portA)
	startBinary(t, cfgB, portB)

	t.Logf("instance A listening on 127.0.0.1:%d (config: %s)", portA, dirA)
	t.Logf("instance B listening on 127.0.0.1:%d (config: %s)", portB, dirB)

	// Both instances must resolve DNS independently.
	respA := queryUDP(t, portA, "example.com", dns.TypeA)
	if respA.Rcode != dns.RcodeSuccess {
		t.Errorf("instance A: DNS query returned %s, want NOERROR", dns.RcodeToString[respA.Rcode])
	} else if len(respA.Answer) == 0 {
		t.Error("instance A: NOERROR but no answer records")
	} else {
		t.Logf("instance A: example.com A -> %d answer(s)", len(respA.Answer))
	}

	respB := queryUDP(t, portB, "example.com", dns.TypeA)
	if respB.Rcode != dns.RcodeSuccess {
		t.Errorf("instance B: DNS query returned %s, want NOERROR", dns.RcodeToString[respB.Rcode])
	} else if len(respB.Answer) == 0 {
		t.Error("instance B: NOERROR but no answer records")
	} else {
		t.Logf("instance B: example.com A -> %d answer(s)", len(respB.Answer))
	}
}
