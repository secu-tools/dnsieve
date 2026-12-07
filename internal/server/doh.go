// Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
// SPDX-License-Identifier: MIT
package server

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/secu-tools/dnsieve/internal/config"
	"github.com/secu-tools/dnsieve/internal/dnsmsg"
	"github.com/secu-tools/dnsieve/internal/edns"
	"github.com/secu-tools/dnsieve/internal/logging"
)

// ServeDoH starts DNS-over-HTTPS listeners on every configured address.
// All addresses share the same port. It blocks until the context is cancelled.
// Returns an error immediately if any address/port cannot be bound.
// Per RFC 8484: supports both POST (application/dns-message) and
// GET (?dns=<base64url>) methods. Supports HTTP/2 natively via Go's
// net/http TLS handling.
func ServeDoH(ctx context.Context, handler *Handler, cfg *config.Config, logger *logging.Logger) error {
	addrs := cfg.Downstream.DoH.ListenAddresses
	port := cfg.Downstream.DoH.Port
	if err := serveDoHAddresses(ctx, handler, addrs, port, cfg, logger); err != nil {
		return fmt.Errorf("DoH: %w", err)
	}
	return nil
}

// serveDoHAddresses starts an HTTP(S) server for each address in addrs on the
// given port. All servers share the same request mux. Returns an error if any
// address fails to bind.
func serveDoHAddresses(ctx context.Context, handler *Handler, addrs []string, port int, cfg *config.Config, logger *logging.Logger) error {
	if len(addrs) == 0 {
		return fmt.Errorf("no listen addresses configured")
	}

	// Build request mux once; shared across all listeners.
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		dohHandler(w, r, handler, logger)
	})

	portStr := strconv.Itoa(port)
	servers := make([]*http.Server, 0, len(addrs))
	runErrCh := make(chan error, len(addrs))

	// Phase 1: bind each address synchronously so bind errors surface early.
	// Use tcp4/tcp6 to prevent dual-stack socket conflicts when both 0.0.0.0
	// and :: are configured (see networkForIP).
	for _, ip := range addrs {
		addr := net.JoinHostPort(ip, portStr)
		tcpNet, _ := networkForIP(ip)

		srv := &http.Server{
			Addr:              addr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    4096,
		}

		if err := startDOHListenerGoroutine(srv, addr, tcpNet, cfg, logger, runErrCh); err != nil {
			// Shut down every server that started successfully before
			// returning the error so no goroutines are leaked.
			shutCtx, shutCancel := context.WithTimeout(context.Background(), time.Second)
			for _, s := range servers {
				s.Shutdown(shutCtx) //nolint:errcheck
			}
			shutCancel()
			return err
		}
		servers = append(servers, srv)
	}

	// Phase 2: wait for context cancellation or an unexpected runtime error.
	select {
	case <-ctx.Done():
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		for _, srv := range servers {
			if err := srv.Shutdown(shutCtx); err != nil {
				logger.Warnf("DoH server shutdown error: %v", err)
			}
		}
		return nil
	case err := <-runErrCh:
		// One server crashed after startup; shut down the rest.
		shutCtx, shutCancel := context.WithTimeout(context.Background(), time.Second)
		for _, s := range servers {
			s.Shutdown(shutCtx) //nolint:errcheck
		}
		shutCancel()
		return err
	}
}

// startDOHListenerGoroutine binds the TCP port synchronously (so the caller
// can rely on the port being open on return) and then hands the listener to
// http.Server.Serve in a background goroutine. Any serve error is forwarded
// to errCh; the initial listen error is returned directly so callers get
// immediate feedback without needing to poll errCh.
// tcpNet must be "tcp4" or "tcp6" to prevent dual-stack socket conflicts.
func startDOHListenerGoroutine(srv *http.Server, addr, tcpNet string, cfg *config.Config, logger *logging.Logger, errCh chan<- error) error {
	if cfg.Downstream.DoH.UsePlaintextHTTP {
		ln, err := net.Listen(tcpNet, addr)
		if err != nil {
			return fmt.Errorf("bind %s: %w", addr, cleanBindErr(err))
		}
		go func() {
			logger.Infof("DoH (HTTP plaintext) listening on %s", addr)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("HTTP %s: %w", addr, err)
			}
		}()
		return nil
	}

	tlsCfg, err := listenerTLSConfig(cfg, cfg.DoHTLS(), "DoH", true, logger)
	if err != nil {
		return fmt.Errorf("TLS config: %w", err)
	}
	// RFC 8484 Section 5.2: HTTP/2 is the minimum recommended version, and
	// DDR advertises "h2". Serving through a pre-wrapped TLS listener, the
	// server only speaks HTTP/2 when ALPN offers it.
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	srv.TLSConfig = tlsCfg

	ln, err := net.Listen(tcpNet, addr)
	if err != nil {
		return fmt.Errorf("bind %s: %w", addr, cleanBindErr(err))
	}
	go func() {
		logger.Infof("DoH (HTTPS/HTTP2) listening on %s", addr)
		if err := srv.Serve(tls.NewListener(ln, tlsCfg)); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("HTTPS %s: %w", addr, err)
		}
	}()
	return nil
}

// readDOHWireQuery extracts the raw DNS wire query from a DoH HTTP request.
// Supports:
//   - POST with Content-Type: application/dns-message (RFC 8484)
//   - GET with ?dns=<base64url> (RFC 8484)
//   - GET with ?name=<domain>&type=<type> with Accept: application/dns-json
//     (Google JSON DNS API, widely supported by clients)
func readDOHWireQuery(r *http.Request) ([]byte, int, string) {
	switch r.Method {
	case http.MethodPost:
		// RFC 8484 s6: tolerate valid MIME parameters (e.g. charset=utf-8)
		// and case differences per RFC 2045; only the base type must match.
		ct := r.Header.Get("Content-Type")
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || mediaType != "application/dns-message" {
			return nil, http.StatusUnsupportedMediaType, "Unsupported Media Type. POST must use Content-Type: application/dns-message."
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil {
			return nil, http.StatusBadRequest, "Failed to read request body."
		}
		return body, http.StatusOK, ""
	case http.MethodGet:
		params := r.URL.Query()
		// RFC 8484: ?dns=<base64url>
		dnsParam := params.Get("dns")
		if dnsParam != "" {
			wire, err := decodeBase64URL(dnsParam)
			if err != nil {
				return nil, http.StatusBadRequest, "Invalid base64url in ?dns= parameter."
			}
			return wire, http.StatusOK, ""
		}
		// JSON API: ?name=<domain>&type=<type>
		if params.Get("name") != "" {
			return buildQueryFromJSONParams(params)
		}
		return nil, http.StatusBadRequest, "Missing ?dns= or ?name= parameter. Use ?dns=<base64url> (RFC 8484) or ?name=<domain>&type=<type> (JSON API)."
	default:
		return nil, http.StatusMethodNotAllowed, "Method not allowed. DoH supports GET and POST only."
	}
}

// isJSONAccept returns true if the Accept header indicates DNS JSON format.
func isJSONAccept(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "application/dns-json")
}

// buildQueryFromJSONParams constructs a DNS wire query from ?name= and ?type=
// query parameters (Google JSON DNS API format).
func buildQueryFromJSONParams(params url.Values) ([]byte, int, string) {
	name := params.Get("name")
	if name == "" {
		return nil, http.StatusBadRequest, "Missing ?name= parameter."
	}
	// RFC 1035: domain names are limited to 253 characters (without trailing
	// dot). Enforce this before packing so an oversized name returns 400
	// (client error) instead of 500 (internal error).
	if len(name) > 253 {
		return nil, http.StatusBadRequest, "Name parameter exceeds the maximum DNS name length of 253 characters."
	}

	typeStr := params.Get("type")
	if typeStr == "" {
		typeStr = "A"
	}

	qtype := parseQueryType(typeStr)
	if qtype == 0 {
		return nil, http.StatusBadRequest, "Invalid type parameter."
	}

	name = dnsutil.Fqdn(name)
	query := dnsutil.SetQuestion(new(dns.Msg), name, qtype)
	if query == nil {
		// dnsutil.SetQuestion returns nil when qtype is valid (non-zero) but
		// not registered in dns.TypeToRR (e.g. meta-qtypes like ANY/255).
		return nil, http.StatusBadRequest, "Unsupported DNS type."
	}
	query.ID = 0 // RFC 8484 s4.1

	// ?do= and ?cd= stand in for the DO and CD bits.
	query.CheckingDisabled = jsonFlag(params.Get("cd"))
	// The JSON AD field always reports validation, so set AD in the query
	// (RFC 6840 s5.7) to keep it through prepareClientResponse.
	query.AuthenticatedData = true
	// ?edns_client_subnet= rides in an ECS option, where a wire client's
	// subnet is: the EDNS privacy mode then treats it exactly as it treats
	// that one (dropped in strip mode, replaced in substitute mode, forwarded
	// and cached per subnet in forward mode only when publicly routable).
	ecs := jsonECS(params.Get("edns_client_subnet"))
	if do := jsonFlag(params.Get("do")); do || ecs != nil {
		// Pack builds the OPT record from these message-level fields.
		query.UDPSize = 4096
		query.Security = do
	}
	if ecs != nil {
		query.Pseudo = append(query.Pseudo, ecs)
	}

	// Pack failure here indicates an invalid DNS name (e.g. a label exceeding
	// 63 characters). This is a client error, not an internal server error.
	if err := query.Pack(); err != nil {
		return nil, http.StatusBadRequest, "Invalid domain name."
	}
	return query.Data, http.StatusOK, ""
}

// jsonFlag reports whether a JSON API flag parameter (?do=, ?cd=) is set:
// "1", "true", "t" or "yes" in any case.
func jsonFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "t", "yes":
		return true
	}
	return false
}

// jsonECS returns the ECS option for a JSON ?edns_client_subnet= value: an
// address/length prefix, or a bare address taken as a full-length prefix,
// with the host bits cleared (RFC 7871 s6). It returns nil for an empty or
// unparseable value, which is then ignored like a missing one.
func jsonECS(v string) *dns.SUBNET {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		a, aerr := netip.ParseAddr(v)
		if aerr != nil || a.Zone() != "" {
			return nil
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.IsValid() || p.Addr().Is4In6() {
		return nil
	}
	return edns.SubnetFromPrefix(p)
}

// parseQueryType converts a type string (e.g., "A", "AAAA", "28") to a
// DNS type number.
func parseQueryType(s string) uint16 {
	// Try numeric first
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return uint16(n)
	}
	// Try standard name
	if t, ok := dns.StringToType[strings.ToUpper(s)]; ok {
		return t
	}
	return 0
}

// dohHandler processes a single DoH request per RFC 8484.
// Also supports the JSON DNS API (application/dns-json).
func dohHandler(w http.ResponseWriter, r *http.Request, handler *Handler, logger *logging.Logger) {
	defer func() {
		if rec := recover(); rec != nil {
			logger.Errorf("Panic in DoH handler: %v", rec)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
	}()

	// CORS headers
	w.Header().Set("Access-Control-Allow-Origin", "*")
	// JSON and wire replies share a URL, so shared HTTP caches must key on
	// Accept (RFC 9110 s12.5.5).
	w.Header().Set("Vary", "Accept")

	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
		w.Header().Set("Access-Control-Max-Age", "86400")
		w.WriteHeader(http.StatusNoContent)
		return
	}

	wantJSON := isJSONAccept(r)

	wireQuery, statusCode, errMsg := readDOHWireQuery(r)
	if statusCode != http.StatusOK {
		// RFC 8484 s5.1: error responses must not be cached by intermediaries.
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, errMsg, statusCode)
		return
	}

	// Parse the query
	query := new(dns.Msg)
	query.Data = wireQuery
	if err := query.Unpack(); err != nil {
		// Unparsable records after a readable question get a FORMERR in a
		// 2xx reply (RFC 8484 s4.2.1); only an unreadable question or a
		// response is an HTTP error.
		resp := formErrReply(wireQuery)
		if resp == nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Invalid DNS message.", http.StatusBadRequest)
			return
		}
		logger.Debugf("Answering %s to a DoH query that does not parse: %v", dns.RcodeToString[resp.Rcode], err)
		writeDoHReply(w, resp, replyInfo{}, wantJSON, logger)
		return
	}

	// Attach client metadata to the context for structured logging.
	// HandleQuery stamps the client's ID on the response; upstream queries
	// carry IDs of their own (and 0 on the DoH wire, RFC 8484 s4.1).
	ip, port := parseRemoteAddrString(r.RemoteAddr)
	ctx := WithClientMeta(r.Context(), &ClientMeta{IP: ip, Port: port, Protocol: "doh"})

	// The same request check the plain and DoT listeners make (acceptMsg);
	// the rest are rejectQuery's, in handle, on every transport.
	if acceptMsg(query) == dns.MsgIgnore {
		// Not a query (QR=1). The DNS listeners send nothing back; over
		// HTTP the request is malformed.
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Invalid DNS message.", http.StatusBadRequest)
		return
	}
	resp, info := handler.handle(ctx, query)

	handler.prepareClientResponse(query, resp, edns.TransportHTTPS)
	writeDoHReply(w, resp, info, wantJSON, logger)
}

// writeDoHReply sends resp as a DNS JSON or RFC 8484 wire reply.
func writeDoHReply(w http.ResponseWriter, resp *dns.Msg, info replyInfo, wantJSON bool, logger *logging.Logger) {
	if wantJSON {
		writeJSONResponse(w, resp, info, logger)
		return
	}

	if err := resp.Pack(); err != nil {
		logger.Warnf("Failed to pack DNS response: %v", err)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Internal error.", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	setCacheControl(w, resp, info)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(resp.Data); err != nil {
		logger.Debugf("Failed to write DoH response: %v", err)
	}
}

// decodeBase64URL decodes the RFC 8484 ?dns= parameter (base64url, unpadded
// per RFC 8484 s6). Complete "="/"==" padding is tolerated; partial or excess
// padding, CR and LF are rejected.
func decodeBase64URL(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64url: line break in input")
	}
	if strings.HasSuffix(s, "=") {
		return base64.URLEncoding.DecodeString(s)
	}
	return base64.RawURLEncoding.DecodeString(s)
}

// setCacheControl applies the RFC 8484 s5.1 Cache-Control policy: answers
// (NOERROR, NXDOMAIN) and blocked replies get the lowest TTL sent as max-age;
// every other rcode is no-store, as DNSieve's own cache does not keep it.
func setCacheControl(w http.ResponseWriter, resp *dns.Msg, info replyInfo) {
	if !info.blocked && resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		w.Header().Set("Cache-Control", "no-store")
		return
	}
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", computeMaxAge(resp, info.emptyTTL)))
}

// computeMaxAge is the Cache-Control max-age of a reply: its lowest answer or
// authority TTL, or emptyTTL when it has no such record (see replyInfo). A
// TTL of 0 gives max-age=0: the freshness lifetime must not exceed it. With
// no answer records, an authority SOA's MINIMUM caps it too (RFC 8484 s5.1).
func computeMaxAge(msg *dns.Msg, emptyTTL uint32) uint32 {
	ttl, ok := dnsmsg.LowestTTL(msg)
	if !ok {
		return emptyTTL
	}
	if len(msg.Answer) == 0 {
		for _, rr := range msg.Ns {
			if soa, isSOA := rr.(*dns.SOA); isSOA {
				ttl = min(ttl, soa.Minttl)
			}
		}
	}
	return ttl
}

// --- JSON DNS API (application/dns-json) ---

// dnsJSONResponse is the JSON API response format compatible with
// Google/Cloudflare JSON DNS APIs.
type dnsJSONResponse struct {
	Status     int         `json:"Status"`
	TC         bool        `json:"TC"`
	RD         bool        `json:"RD"`
	RA         bool        `json:"RA"`
	AD         bool        `json:"AD"`
	CD         bool        `json:"CD"`
	Question   []dnsJSONRR `json:"Question,omitempty"`
	Answer     []dnsJSONRR `json:"Answer,omitempty"`
	Authority  []dnsJSONRR `json:"Authority,omitempty"`
	Additional []dnsJSONRR `json:"Additional,omitempty"`
	Comment    string      `json:"Comment,omitempty"`
}

type dnsJSONRR struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"TTL,omitempty"`
	Data string `json:"data,omitempty"`
}

func writeJSONResponse(w http.ResponseWriter, resp *dns.Msg, info replyInfo, logger *logging.Logger) {
	jr := dnsJSONResponse{
		Status: int(resp.Rcode),
		TC:     resp.Truncated,
		RD:     resp.RecursionDesired,
		RA:     resp.RecursionAvailable,
		AD:     resp.AuthenticatedData,
		CD:     resp.CheckingDisabled,
	}

	for _, q := range resp.Question {
		jr.Question = append(jr.Question, dnsJSONRR{
			Name: q.Header().Name,
			Type: dns.RRToType(q),
		})
	}
	jr.Answer = rrToJSON(resp.Answer)
	jr.Authority = rrToJSON(resp.Ns)
	jr.Additional = rrToJSON(resp.Extra)

	w.Header().Set("Content-Type", "application/dns-json")
	setCacheControl(w, resp, info)
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	if err := enc.Encode(jr); err != nil {
		logger.Debugf("Failed to write JSON DoH response: %v", err)
	}
}

func rrToJSON(rrs []dns.RR) []dnsJSONRR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dnsJSONRR, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, dnsJSONRR{
			Name: rr.Header().Name,
			Type: dns.RRToType(rr),
			TTL:  rr.Header().TTL,
			Data: rrDataString(rr),
		})
	}
	return out
}

// rrDataString returns the RDATA portion of an RR as a string.
func rrDataString(rr dns.RR) string {
	s := rr.String()
	// The String() format is "owner TTL CLASS TYPE rdata..."
	// We want everything after the type field.
	parts := strings.Fields(s)
	if len(parts) < 5 {
		return s
	}
	return strings.Join(parts[4:], " ")
}
