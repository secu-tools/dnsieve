// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package speed

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/logging"
	"github.com/secu-tools/dnsieve/internal/testutil"
	"github.com/secu-tools/dnsieve/internal/upstream"
)

// shortQueryTimeout lowers the per-query timeout for one test.
func shortQueryTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := speedQueryTimeout
	speedQueryTimeout = d
	t.Cleanup(func() { speedQueryTimeout = old })
}

// fakeNetTimeout is a net.Error that reports a timeout without saying so in
// its text.
type fakeNetTimeout struct{}

func (fakeNetTimeout) Error() string   { return "operation did not complete" }
func (fakeNetTimeout) Timeout() bool   { return true }
func (fakeNetTimeout) Temporary() bool { return true }

func TestIsTimeout(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"context deadline", context.DeadlineExceeded, true},
		{"wrapped context deadline (DoH)", fmt.Errorf("Post: %w", context.DeadlineExceeded), true},
		{"os deadline", fmt.Errorf("read udp: %w", os.ErrDeadlineExceeded), true},
		{"net.Error timeout", &net.OpError{Op: "read", Net: "udp", Err: fakeNetTimeout{}}, true},
		{"i/o timeout text", errors.New("read udp 127.0.0.1:53: i/o timeout"), true},
		{"TLS handshake timeout text", errors.New("Post: net/http: TLS handshake timeout"), true},
		{"timed out text", errors.New("dial tcp: operation timed out"), true},
		{"connection refused", errors.New("dial udp: connection refused"), false},
		{"certificate", errors.New("x509: certificate has expired"), false},
		{"canceled", context.Canceled, false},
		{"other", errors.New("unpack DoH response: bad rdata"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := upstream.IsTimeout(tt.err); got != tt.want {
				t.Errorf("IsTimeout(%v)=%v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestClassifyError_Statuses(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus string
		wantError  string
	}{
		{"query deadline", fmt.Errorf("Post: %w", context.DeadlineExceeded), "TIMEOUT", "no response within 5s"},
		// Contains "tls", but it is a timeout, not a certificate problem.
		{"TLS handshake timeout", errors.New("Post: net/http: TLS handshake timeout"), "TIMEOUT", "Post: net/http: TLS handshake timeout"},
		{"i/o timeout", errors.New("read udp: i/o timeout"), "TIMEOUT", "read udp: i/o timeout"},
		{"certificate", errors.New("x509: certificate has expired"), "CERT_ERR", "x509: certificate has expired"},
		{"refused", errors.New("dial udp: connection refused"), "CONN_ERR", "dial udp: connection refused"},
		{"other", errors.New("unexpected HTTP status 502"), "ERROR", "unexpected HTTP status 502"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &ServerResult{}
			classifyError(r, "example.com", dns.TypeA, tt.err)
			dr := r.DomainResults[0]
			if dr.Status != tt.wantStatus || dr.Error != tt.wantError {
				t.Errorf("Status=%q Error=%q, want %q %q", dr.Status, dr.Error, tt.wantStatus, tt.wantError)
			}
			if dr.QType != dns.TypeA || dr.Domain != "example.com" {
				t.Errorf("QType=%d Domain=%q", dr.QType, dr.Domain)
			}
			counts := map[string]int{"TIMEOUT": r.Timeouts, "CERT_ERR": r.CertErrors, "CONN_ERR": r.ConnErrors, "ERROR": r.DNSErrors}
			for status, n := range counts {
				want := 0
				if status == tt.wantStatus {
					want = 1
				}
				if n != want {
					t.Errorf("%s counter=%d, want %d", status, n, want)
				}
			}
			if r.SuccessCount != 0 || len(r.Latencies) != 0 {
				t.Errorf("a failure must not count as a response: Success=%d Latencies=%d", r.SuccessCount, len(r.Latencies))
			}
		})
	}
}

// A client that never answers is a TIMEOUT through the real query path.
func TestQueryDomainType_HangingClientTimesOut(t *testing.T) {
	shortQueryTimeout(t, 50*time.Millisecond)
	r := &ServerResult{}
	queryDomainType(t.Context(), r, hangingClient{}, "example.com", dns.TypeTXT)
	dr := r.DomainResults[0]
	if dr.Status != "TIMEOUT" || dr.Error != "no response within 50ms" || r.Timeouts != 1 {
		t.Errorf("Status=%q Error=%q Timeouts=%d", dr.Status, dr.Error, r.Timeouts)
	}
}

type hangingClient struct{}

func (hangingClient) Query(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
	<-ctx.Done()
	return nil, fmt.Errorf("Post: %w", ctx.Err())
}
func (hangingClient) String() string { return "hanging" }
func (hangingClient) Close()         {}

// The DoH client's own error for a slow server is recognised as a timeout,
// not a certificate or generic error.
func TestTestServer_DoHTimeout(t *testing.T) {
	shortQueryTimeout(t, 200*time.Millisecond)
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })

	r := testServer(t.Context(), config.UpstreamServer{Address: srv.URL + "/dns-query", Protocol: "doh"},
		noVerify, "", "auto", []Target{{"example.com", []uint16{dns.TypeA}}})
	if len(r.DomainResults) != 1 {
		t.Fatalf("results=%d, errors=%v", len(r.DomainResults), r.Errors)
	}
	dr := r.DomainResults[0]
	if dr.Status != "TIMEOUT" || r.Timeouts != 1 || r.CertErrors != 0 || r.DNSErrors != 0 {
		t.Errorf("Status=%q Error=%q Timeouts=%d CertErrors=%d DNSErrors=%d",
			dr.Status, dr.Error, r.Timeouts, r.CertErrors, r.DNSErrors)
	}
}

// A UDP upstream that never replies is a TIMEOUT.
func TestRunTests_SilentUDPUpstreamTimesOut(t *testing.T) {
	shortQueryTimeout(t, 100*time.Millisecond)
	addr := silentUDPServer(t)
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "udp"}}}
	r := runTests(t.Context(), cfg, []string{"example.com"})[0]
	if dr := r.DomainResults[0]; dr.Status != "TIMEOUT" || r.Timeouts != 1 || r.ConnErrors != 0 {
		t.Errorf("Status=%q Error=%q Timeouts=%d ConnErrors=%d", dr.Status, dr.Error, r.Timeouts, r.ConnErrors)
	}
}

// silentUDPServer is a UDP upstream that never replies.
func silentUDPServer(t *testing.T) string {
	t.Helper()
	return startMockUDPServer(t, func(*dns.Msg) *dns.Msg { return nil })
}

func TestRunStartupTest_WarnsAboutTimeouts(t *testing.T) {
	shortQueryTimeout(t, 50*time.Millisecond)
	addr := silentUDPServer(t)
	cfg := &config.Config{Upstream: []config.UpstreamServer{{Address: addr, Protocol: "udp"}}}
	var buf testutil.SyncBuffer
	logger := logging.NewWriterLogger(&buf, logging.Config{Synchronous: true}, "test")
	RunStartupTest(t.Context(), cfg, logger)

	out := buf.String()
	if !strings.Contains(out, "had 3 timeout(s)") {
		t.Errorf("missing timeout warning:\n%s", out)
	}
	if strings.Contains(out, "connection error") || strings.Contains(out, "DNS error") {
		t.Errorf("timeouts must not be reported as other errors:\n%s", out)
	}
}

func TestPrintDomainRow_ShowsFailureReason(t *testing.T) {
	long := "Post: " + strings.Repeat("x", 200)
	got := captureFile(t, func(f *os.File) {
		printDomainResults(f, []DomainResult{
			{Domain: "a.example", QType: dns.TypeA, Status: "TIMEOUT", Error: "no response within 5s"},
			{Domain: "b.example", QType: dns.TypeA, Status: "ERROR", Error: long, EDECode: "15:Blocked"},
		})
	})
	lines := strings.Split(got, "\n")
	if !strings.Contains(lines[3], "TIMEOUT") || !strings.HasSuffix(lines[3], "  no response within 5s") {
		t.Errorf("timeout row: %q", lines[3])
	}
	row := lines[5]
	if !strings.HasSuffix(row, "...") || strings.Contains(row, strings.Repeat("x", 100)) {
		t.Errorf("long reason not truncated: %q", row)
	}
	if strings.Contains(row, "15:Blocked") {
		t.Errorf("the failure reason replaces the EDE column: %q", row)
	}
}

func TestTruncateText(t *testing.T) {
	if got := truncateText("short", 10); got != "short" {
		t.Errorf("got %q", got)
	}
	if got := truncateText("0123456789abc", 10); got != "0123456..." {
		t.Errorf("got %q", got)
	}
	// "\u00fc" is two bytes; a cut at byte 7 would split it.
	if got := truncateText("012345\u00fc789abc", 10); got != "012345..." {
		t.Errorf("got %q, want the cut before the two-byte character", got)
	}
}
