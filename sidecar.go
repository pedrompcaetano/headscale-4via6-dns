package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
	dnsClassIN  = 1

	dnsRcodeSuccess        = 0
	dnsRcodeFormatError    = 1
	dnsRcodeNameError      = 3
	dnsRcodeNotImplemented = 4
	dnsRcodeRefused        = 5

	dnsFlagQR = 0x8000
	dnsFlagAA = 0x0400
	dnsFlagRD = 0x0100
)

var viaRange = netip.MustParsePrefix("fd7a:115c:a1e0:b1a::/64")

// routeStore holds the 4via6 route prefixes currently served by Headscale.
type routeStore struct {
	mu     sync.RWMutex
	routes []netip.Prefix
}

// Replace swaps the active route set and reports whether it changed.
func (s *routeStore) Replace(routes []netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := !slices.Equal(s.routes, routes)
	s.routes = routes

	return changed
}

// Contains reports whether addr falls inside an active 4via6 route.
func (s *routeStore) Contains(addr netip.Addr) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, route := range s.routes {
		if route.Contains(addr) {
			return true
		}
	}

	return false
}

// Len returns the number of active 4via6 routes.
func (s *routeStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return len(s.routes)
}

// headscaleClient reads the active routes from the Headscale v1 API.
type headscaleClient struct {
	baseURL string
	apiKey  string
	client  *http.Client
}

func newHeadscaleClient(baseURL, apiKey, caCertPath string) (*headscaleClient, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	if caCertPath != "" {
		pem, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("reading CA certificate: %w", err)
		}

		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}

		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %q", caCertPath)
		}

		transport.TLSClientConfig.RootCAs = pool
	}

	return &headscaleClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		client: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
		},
	}, nil
}

// routes fetches /api/v1/node and extracts the active 4via6 prefixes.
func (c *headscaleClient) routes(ctx context.Context) ([]netip.Prefix, error) {
	url := c.baseURL + "/api/v1/node"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: unexpected status %s: %s", url, resp.Status, strings.TrimSpace(string(body)))
	}

	lists, err := decodeRouteLists(body)
	if err != nil {
		return nil, err
	}

	return parse4via6Routes(lists), nil
}

// decodeRouteLists accepts both the v0.29 ListNodesResponse wrapper and a bare
// node array. Route fields may use protojson camelCase or proto snake_case.
func decodeRouteLists(body []byte) ([][]string, error) {
	var top any
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, fmt.Errorf("decoding Headscale response: %w", err)
	}

	var rawNodes []any

	switch v := top.(type) {
	case map[string]any:
		nodes, ok := v["nodes"].([]any)
		if !ok {
			return nil, errors.New("decoding Headscale response: missing nodes array")
		}

		rawNodes = nodes
	case []any:
		rawNodes = v
	default:
		return nil, errors.New("decoding Headscale response: expected object or array")
	}

	lists := make([][]string, 0, len(rawNodes))

	for _, rawNode := range rawNodes {
		node, ok := rawNode.(map[string]any)
		if !ok {
			continue
		}

		// v0.29.9 sets subnetRoutes to primary (actively served) routes plus
		// exit routes. Newer APIs call the same field servingRoutes. Prefer
		// serving routes so unapproved/unserved prefixes never resolve.
		if routes, ok := firstStringSlice(
			node,
			"servingRoutes",
			"serving_routes",
			"subnetRoutes",
			"subnet_routes",
		); ok {
			lists = append(lists, routes)
			continue
		}

		// Older/alternate payloads may expose only advertised and approved
		// routes. Use their intersection so the sidecar still only answers
		// for routes a router currently announces and the control server has
		// approved.
		available, hasAvailable := firstStringSlice(
			node,
			"availableRoutes",
			"available_routes",
			"advertisedRoutes",
			"advertised_routes",
		)
		approved, hasApproved := firstStringSlice(
			node,
			"approvedRoutes",
			"approved_routes",
			"enabledRoutes",
			"enabled_routes",
		)

		if hasAvailable && hasApproved {
			lists = append(lists, intersectRoutes(available, approved))
		}
	}

	return lists, nil
}

func firstStringSlice(m map[string]any, keys ...string) ([]string, bool) {
	for _, key := range keys {
		raw, ok := m[key]
		if !ok {
			continue
		}

		if raw == nil {
			return nil, true
		}

		items, ok := raw.([]any)
		if !ok {
			continue
		}

		out := make([]string, 0, len(items))

		for _, item := range items {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}

		return out, true
	}

	return nil, false
}

func intersectRoutes(a, b []string) []string {
	set := make(map[string]struct{}, len(b))
	for _, route := range b {
		set[route] = struct{}{}
	}

	out := make([]string, 0, len(a))
	for _, route := range a {
		if _, ok := set[route]; ok {
			out = append(out, route)
		}
	}

	return out
}

func parse4via6Routes(lists [][]string) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{})

	for _, list := range lists {
		for _, raw := range list {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				continue
			}

			prefix = prefix.Masked()
			if !is4via6Route(prefix) {
				continue
			}

			seen[prefix] = struct{}{}
		}
	}

	routes := make([]netip.Prefix, 0, len(seen))
	for prefix := range seen {
		routes = append(routes, prefix)
	}

	slices.SortFunc(routes, netip.Prefix.Compare)

	return routes
}

func is4via6Route(prefix netip.Prefix) bool {
	return prefix.IsValid() &&
		prefix.Addr().Is6() &&
		viaRange.Contains(prefix.Addr()) &&
		prefix.Bits() >= 96 &&
		prefix.Bits() <= 128
}

// parse4via6Name decodes Q-R-S-T-via-X.<domain> into its 4via6 address.
func parse4via6Name(name, domain string) (netip.Addr, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	suffix := "." + domain
	if !strings.HasSuffix(name, suffix) {
		return netip.Addr{}, false
	}

	label := strings.TrimSuffix(name, suffix)
	if label == "" || strings.Contains(label, ".") {
		return netip.Addr{}, false
	}

	if strings.Count(label, "-via-") != 1 {
		return netip.Addr{}, false
	}

	v4Part, sitePart, ok := strings.Cut(label, "-via-")
	if !ok || v4Part == "" || sitePart == "" {
		return netip.Addr{}, false
	}

	if !allDecimal(sitePart) {
		return netip.Addr{}, false
	}

	siteID, err := strconv.ParseUint(sitePart, 10, 16)
	if err != nil {
		return netip.Addr{}, false
	}

	if strings.Count(v4Part, "-") != 3 {
		return netip.Addr{}, false
	}

	ipv4, err := netip.ParseAddr(strings.ReplaceAll(v4Part, "-", "."))
	if err != nil || !ipv4.Is4() {
		return netip.Addr{}, false
	}

	return mapVia4(uint32(siteID), ipv4), true
}

func allDecimal(s string) bool {
	if s == "" {
		return false
	}

	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

func mapVia4(siteID uint32, ipv4 netip.Addr) netip.Addr {
	addr := viaRange.Addr().As16()
	binary.BigEndian.PutUint32(addr[8:], siteID)

	v4 := ipv4.As4()
	copy(addr[12:], v4[:])

	return netip.AddrFrom16(addr)
}

func isUnderDomain(name, domain string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")

	return name == domain || strings.HasSuffix(name, "."+domain)
}

// dnsHandler answers A/AAAA queries for 4via6 MagicDNS-style names.
type dnsHandler struct {
	domain string
	store  *routeStore
	ttl    uint32
}

type queryStatus int

const (
	statusRefused queryStatus = iota
	statusNXDOMAIN
	statusExists
)

type dnsQuery struct {
	id       uint16
	flags    uint16
	opcode   uint16
	qname    string
	qtype    uint16
	qclass   uint16
	question []byte
}

func (h *dnsHandler) respond(req []byte) []byte {
	if len(req) < 12 {
		return nil
	}

	q, err := parseQuery(req)
	if err != nil {
		return buildErrorResponse(req, dnsRcodeFormatError)
	}

	if q.opcode != 0 {
		return buildQuestionResponse(q, dnsRcodeNotImplemented, false, netip.Addr{}, 0)
	}

	if q.qclass != dnsClassIN {
		return buildQuestionResponse(q, dnsRcodeRefused, false, netip.Addr{}, 0)
	}

	name := strings.TrimSuffix(strings.ToLower(q.qname), ".")
	if !isUnderDomain(name, h.domain) {
		return buildQuestionResponse(q, dnsRcodeRefused, false, netip.Addr{}, 0)
	}

	addr, ok := parse4via6Name(name, h.domain)
	if !ok || !h.store.Contains(addr) {
		return buildQuestionResponse(q, dnsRcodeNameError, true, netip.Addr{}, 0)
	}

	if q.qtype == dnsTypeAAAA || q.qtype == 255 {
		return buildQuestionResponse(q, dnsRcodeSuccess, true, addr, h.ttl)
	}

	// The name exists; A and other record types have an empty answer, as
	// Tailscale's 4via6 synthesis does for A queries.
	return buildQuestionResponse(q, dnsRcodeSuccess, true, netip.Addr{}, 0)
}

func parseQuery(msg []byte) (dnsQuery, error) {
	if len(msg) < 12 {
		return dnsQuery{}, errors.New("short DNS header")
	}

	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&dnsFlagQR != 0 {
		return dnsQuery{}, errors.New("query has QR set")
	}

	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return dnsQuery{}, errors.New("expected exactly one question")
	}

	name, next, err := readName(msg, 12)
	if err != nil {
		return dnsQuery{}, err
	}

	if next+4 > len(msg) {
		return dnsQuery{}, errors.New("truncated question")
	}

	qtype := binary.BigEndian.Uint16(msg[next : next+2])
	qclass := binary.BigEndian.Uint16(msg[next+2 : next+4])

	return dnsQuery{
		id:       binary.BigEndian.Uint16(msg[0:2]),
		flags:    flags,
		opcode:   (flags & 0x7800) >> 11,
		qname:    name,
		qtype:    qtype,
		qclass:   qclass,
		question: append([]byte(nil), msg[12:next+4]...),
	}, nil
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	total := 0

	for {
		if off >= len(msg) {
			return "", off, errors.New("truncated QNAME")
		}

		length := int(msg[off])
		off++

		if length == 0 {
			break
		}

		if length&0xC0 != 0 {
			return "", off, errors.New("compressed QNAME not supported")
		}

		if length > 63 || off+length > len(msg) {
			return "", off, errors.New("invalid QNAME label")
		}

		label := msg[off : off+length]
		off += length
		total += length + 1
		if total > 255 {
			return "", off, errors.New("QNAME too long")
		}

		labels = append(labels, strings.ToLower(string(label)))
	}

	return strings.Join(labels, "."), off, nil
}

func buildErrorResponse(req []byte, rcode uint16) []byte {
	out := make([]byte, 12)
	copy(out[0:2], req[0:2])

	flags := uint16(dnsFlagQR) | uint16(rcode&0x0F)
	if len(req) >= 4 {
		flags |= binary.BigEndian.Uint16(req[2:4]) & dnsFlagRD
	}

	binary.BigEndian.PutUint16(out[2:4], flags)

	return out
}

func buildQuestionResponse(
	q dnsQuery,
	rcode uint16,
	authoritative bool,
	aaaa netip.Addr,
	ttl uint32,
) []byte {
	flags := uint16(dnsFlagQR) | (q.opcode << 11) | (q.flags & dnsFlagRD) | (rcode & 0x0F)
	if authoritative {
		flags |= dnsFlagAA
	}

	answerCount := uint16(0)
	if aaaa.IsValid() {
		answerCount = 1
	}

	out := make([]byte, 12, 12+len(q.question)+28)
	binary.BigEndian.PutUint16(out[0:2], q.id)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], answerCount)
	out = append(out, q.question...)

	if aaaa.IsValid() {
		// Pointer to the QNAME at offset 12.
		out = append(out, 0xC0, 0x0C)
		out = binary.BigEndian.AppendUint16(out, dnsTypeAAAA)
		out = binary.BigEndian.AppendUint16(out, dnsClassIN)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = binary.BigEndian.AppendUint16(out, 16)

		addr := aaaa.As16()
		out = append(out, addr[:]...)
	}

	return out
}

// dnsServer serves plain DNS over UDP and TCP.
type dnsServer struct {
	handler *dnsHandler
	udp     net.PacketConn
	tcp     net.Listener
	wg      sync.WaitGroup
}

func startDNSServer(listen string, handler *dnsHandler) (*dnsServer, error) {
	udpConn, err := net.ListenPacket("udp", listen)
	if err != nil {
		return nil, fmt.Errorf("listening UDP %s: %w", listen, err)
	}

	tcpListener, err := net.Listen("tcp", listen)
	if err != nil {
		udpConn.Close()
		return nil, fmt.Errorf("listening TCP %s: %w", listen, err)
	}

	srv := &dnsServer{
		handler: handler,
		udp:     udpConn,
		tcp:     tcpListener,
	}

	srv.wg.Add(2)
	go srv.serveUDP()
	go srv.serveTCP()

	return srv, nil
}

func (s *dnsServer) serveUDP() {
	defer s.wg.Done()

	buf := make([]byte, 65535)

	for {
		n, addr, err := s.udp.ReadFrom(buf)
		if err != nil {
			return
		}

		req := append([]byte(nil), buf[:n]...)

		go func() {
			resp := s.handler.respond(req)
			if len(resp) > 0 {
				_, _ = s.udp.WriteTo(resp, addr)
			}
		}()
	}
}

func (s *dnsServer) serveTCP() {
	defer s.wg.Done()

	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			return
		}

		go s.handleTCP(conn)
	}
}

func (s *dnsServer) handleTCP(conn net.Conn) {
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var lengthBuf [2]byte
	if _, err := io.ReadFull(conn, lengthBuf[:]); err != nil {
		return
	}

	length := binary.BigEndian.Uint16(lengthBuf[:])
	if length == 0 {
		return
	}

	req := make([]byte, length)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}

	resp := s.handler.respond(req)
	if len(resp) == 0 || len(resp) > 65535 {
		return
	}

	out := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
	copy(out[2:], resp)

	_, _ = conn.Write(out)
}

func (s *dnsServer) Close() {
	_ = s.udp.Close()
	_ = s.tcp.Close()
	s.wg.Wait()
}

// runPoller refreshes active routes from Headscale on a fixed interval.
func runPoller(
	ctx context.Context,
	client *headscaleClient,
	store *routeStore,
	interval time.Duration,
) {
	refresh := func() {
		routes, err := client.routes(ctx)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("polling Headscale routes failed: %v", err)
			}

			return
		}

		if store.Replace(routes) {
			log.Printf("active 4via6 routes: %d", len(routes))
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}
