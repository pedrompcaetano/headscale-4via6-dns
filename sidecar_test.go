package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func buildQuery(id uint16, qname string, qtype uint16) []byte {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], dnsFlagRD)
	binary.BigEndian.PutUint16(msg[4:6], 1)

	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}

	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassIN)

	return msg
}

type parsedResponse struct {
	id      uint16
	flags   uint16
	rcode   int
	answers int
	aaaa    netip.Addr
	ttl     uint32
}

func parseResponse(t *testing.T, msg []byte) parsedResponse {
	t.Helper()

	if len(msg) < 12 {
		t.Fatalf("short response: %d bytes", len(msg))
	}

	resp := parsedResponse{
		id:      binary.BigEndian.Uint16(msg[0:2]),
		flags:   binary.BigEndian.Uint16(msg[2:4]),
		rcode:   int(binary.BigEndian.Uint16(msg[2:4]) & 0x0F),
		answers: int(binary.BigEndian.Uint16(msg[6:8])),
	}

	off := 12
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))

	var err error

	for range qd {
		off, err = skipName(msg, off)
		if err != nil {
			t.Fatalf("skipping question name: %v", err)
		}

		off += 4
	}

	for range an {
		off, err = skipName(msg, off)
		if err != nil {
			t.Fatalf("skipping answer name: %v", err)
		}

		if off+10 > len(msg) {
			t.Fatalf("truncated answer")
		}

		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10

		if off+rdlen > len(msg) {
			t.Fatalf("truncated answer data")
		}

		if rrType == dnsTypeAAAA {
			if rdlen != 16 {
				t.Fatalf("AAAA rdlen = %d, want 16", rdlen)
			}

			var raw [16]byte
			copy(raw[:], msg[off:off+16])
			resp.aaaa = netip.AddrFrom16(raw)
			resp.ttl = ttl
		}

		off += rdlen
	}

	return resp
}

func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, fmt.Errorf("truncated name")
		}

		length := int(msg[off])

		switch {
		case length == 0:
			return off + 1, nil
		case length&0xC0 == 0xC0:
			if off+2 > len(msg) {
				return 0, fmt.Errorf("truncated pointer")
			}

			return off + 2, nil
		case length > 63:
			return 0, fmt.Errorf("invalid label length %d", length)
		default:
			off += 1 + length
		}
	}
}

func TestParse4via6Name(t *testing.T) {
	t.Parallel()

	const domain = "4via6.example.com"

	tests := []struct {
		name  string
		input string
		want  netip.Addr
		ok    bool
	}{
		{
			name:  "site_1",
			input: "10-100-10-1-via-1.4via6.example.com.",
			want:  netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:a64:a01"),
			ok:    true,
		},
		{
			name:  "site_0",
			input: "10-100-10-1-via-0.4via6.example.com",
			want:  netip.MustParseAddr("fd7a:115c:a1e0:b1a::a64:a01"),
			ok:    true,
		},
		{
			name:  "case_insensitive",
			input: "10-100-10-42-VIA-7.4VIA6.EXAMPLE.COM",
			want:  netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:7:a64:a2a"),
			ok:    true,
		},
		{
			name:  "wrong_domain",
			input: "10-100-10-1-via-1.other.example.com",
			ok:    false,
		},
		{
			name:  "dotted_ipv4",
			input: "10.100.10.1-via-1.4via6.example.com",
			ok:    false,
		},
		{
			name:  "bad_octet",
			input: "10-100-10-256-via-1.4via6.example.com",
			ok:    false,
		},
		{
			name:  "bad_site_id",
			input: "10-100-10-1-via-65536.4via6.example.com",
			ok:    false,
		},
		{
			name:  "non_numeric_site",
			input: "10-100-10-1-via-x.4via6.example.com",
			ok:    false,
		},
		{
			name:  "extra_label",
			input: "x.10-100-10-1-via-1.4via6.example.com",
			ok:    false,
		},
		{
			name:  "bare_name",
			input: "10-100-10-1-via-1",
			ok:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, ok := parse4via6Name(tt.input, domain)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}

			if ok && got != tt.want {
				t.Fatalf("addr = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestParse4via6Routes(t *testing.T) {
	t.Parallel()

	routes := parse4via6Routes([][]string{{
		"10.100.10.0/24",
		"0.0.0.0/0",
		"fd7a:115c:a1e0:b1a:0:1:a64:a00/120",
		"fd7a:115c:a1e0:b1a:0:2:a00:0/112",
		"fd7a:115c:a1e0:b1a:0:3:a00:0/95",
		"fd7a:115c:a1e0:ffff::/64",
		"fd7a:115c:a1e0:b1a:0:1:a64:a05/120",
	}})

	want := []netip.Prefix{
		netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:1:a64:a00/120"),
		netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:2:a00:0/112"),
	}

	if len(routes) != len(want) {
		t.Fatalf("routes = %v, want %v", routes, want)
	}

	for i := range want {
		if routes[i] != want[i] {
			t.Fatalf("routes[%d] = %s, want %s", i, routes[i], want[i])
		}
	}
}

func TestDecodeRouteLists(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "v0_29_camel_case_wrapper",
			body: `{"nodes":[{"id":1,"subnetRoutes":["fd7a:115c:a1e0:b1a:0:1:a64:a00/120"]}]}`,
			want: []string{"fd7a:115c:a1e0:b1a:0:1:a64:a00/120"},
		},
		{
			name: "snake_case_wrapper",
			body: `{"nodes":[{"id":1,"subnet_routes":["fd7a:115c:a1e0:b1a:0:2:a00:0/112"]}]}`,
			want: []string{"fd7a:115c:a1e0:b1a:0:2:a00:0/112"},
		},
		{
			name: "bare_array",
			body: `[{"servingRoutes":["fd7a:115c:a1e0:b1a:0:3:a00:0/120"]}]`,
			want: []string{"fd7a:115c:a1e0:b1a:0:3:a00:0/120"},
		},
		{
			name: "fallback_intersection",
			body: `{"nodes":[{"availableRoutes":["fd7a:115c:a1e0:b1a:0:4:a00:0/120","fd7a:115c:a1e0:b1a:0:5:a00:0/120"],"approvedRoutes":["fd7a:115c:a1e0:b1a:0:4:a00:0/120"]}]}`,
			want: []string{"fd7a:115c:a1e0:b1a:0:4:a00:0/120"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			lists, err := decodeRouteLists([]byte(tt.body))
			if err != nil {
				t.Fatalf("decodeRouteLists: %v", err)
			}

			if len(lists) != 1 {
				t.Fatalf("got %d route lists, want 1", len(lists))
			}

			if strings.Join(lists[0], ",") != strings.Join(tt.want, ",") {
				t.Fatalf("routes = %v, want %v", lists[0], tt.want)
			}
		})
	}
}

func TestHeadscaleClientRoutes(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/node" {
			t.Errorf("path = %q, want /api/v1/node", r.URL.Path)
		}

		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("Authorization = %q, want Bearer test-key", got)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"nodes":[{"subnetRoutes":["fd7a:115c:a1e0:b1a:0:7:a01:100/120"]}]}`))
	}))
	defer server.Close()

	client, err := newHeadscaleClient(server.URL+"/", "test-key", "")
	if err != nil {
		t.Fatalf("newHeadscaleClient: %v", err)
	}

	routes, err := client.routes(context.Background())
	if err != nil {
		t.Fatalf("routes: %v", err)
	}

	want := netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:7:a01:100/120")
	if len(routes) != 1 || routes[0] != want {
		t.Fatalf("routes = %v, want [%s]", routes, want)
	}

	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	}))
	defer errorServer.Close()

	errorClient, err := newHeadscaleClient(errorServer.URL, "bad", "")
	if err != nil {
		t.Fatalf("newHeadscaleClient error server: %v", err)
	}

	if _, err := errorClient.routes(context.Background()); err == nil {
		t.Fatal("routes succeeded on HTTP 401")
	}
}

func TestHandler(t *testing.T) {
	t.Parallel()

	store := &routeStore{}
	store.Replace([]netip.Prefix{
		netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:1:a64:a00/120"),
	})

	handler := &dnsHandler{
		domain: "4via6.example.com",
		store:  store,
		ttl:    30,
	}

	t.Run("active_route_aaaa", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x1234, "10-100-10-1-via-1.4via6.example.com.", dnsTypeAAAA)
		resp := parseResponse(t, handler.respond(req))

		if resp.id != 0x1234 || resp.rcode != dnsRcodeSuccess || resp.answers != 1 {
			t.Fatalf("unexpected response: %+v", resp)
		}

		want := netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:a64:a01")
		if resp.aaaa != want {
			t.Fatalf("AAAA = %s, want %s", resp.aaaa, want)
		}

		if resp.ttl != 30 {
			t.Fatalf("ttl = %d, want 30", resp.ttl)
		}

		if resp.flags&dnsFlagAA == 0 {
			t.Fatal("AA flag not set")
		}
	})

	t.Run("host_in_active_prefix", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x1235, "10-100-10-42-via-1.4via6.example.com", dnsTypeAAAA)
		resp := parseResponse(t, handler.respond(req))

		want := netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:a64:a2a")
		if resp.rcode != dnsRcodeSuccess || resp.aaaa != want {
			t.Fatalf("response = %+v, want AAAA %s", resp, want)
		}
	})

	t.Run("a_query_empty", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x1236, "10-100-10-1-via-1.4via6.example.com", dnsTypeA)
		resp := parseResponse(t, handler.respond(req))

		if resp.rcode != dnsRcodeSuccess || resp.answers != 0 {
			t.Fatalf("response = %+v, want NOERROR empty", resp)
		}
	})

	t.Run("other_type_empty", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x1237, "10-100-10-1-via-1.4via6.example.com", 15)
		resp := parseResponse(t, handler.respond(req))

		if resp.rcode != dnsRcodeSuccess || resp.answers != 0 {
			t.Fatalf("response = %+v, want NOERROR empty", resp)
		}
	})

	t.Run("outside_active_prefix_nxdomain", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x1238, "10-100-11-1-via-1.4via6.example.com", dnsTypeAAAA)
		resp := parseResponse(t, handler.respond(req))

		if resp.rcode != dnsRcodeNameError || resp.answers != 0 {
			t.Fatalf("response = %+v, want NXDOMAIN", resp)
		}
	})

	t.Run("other_site_nxdomain", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x1239, "10-100-10-1-via-2.4via6.example.com", dnsTypeAAAA)
		resp := parseResponse(t, handler.respond(req))

		if resp.rcode != dnsRcodeNameError || resp.answers != 0 {
			t.Fatalf("response = %+v, want NXDOMAIN", resp)
		}
	})

	t.Run("invalid_name_nxdomain", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x123A, "not-a-4via6-name.4via6.example.com", dnsTypeAAAA)
		resp := parseResponse(t, handler.respond(req))

		if resp.rcode != dnsRcodeNameError || resp.answers != 0 {
			t.Fatalf("response = %+v, want NXDOMAIN", resp)
		}
	})

	t.Run("outside_domain_refused", func(t *testing.T) {
		t.Parallel()

		req := buildQuery(0x123B, "10-100-10-1-via-1.example.net", dnsTypeAAAA)
		resp := parseResponse(t, handler.respond(req))

		if resp.rcode != dnsRcodeRefused || resp.answers != 0 {
			t.Fatalf("response = %+v, want REFUSED", resp)
		}

		if resp.flags&dnsFlagAA != 0 {
			t.Fatal("AA flag set on REFUSED response")
		}
	})

	t.Run("withdrawn_route_nxdomain", func(t *testing.T) {
		t.Parallel()

		removed := &routeStore{}
		removed.Replace([]netip.Prefix{
			netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:1:a64:a00/120"),
		})
		h := &dnsHandler{domain: "4via6.example.com", store: removed, ttl: 30}

		removed.Replace(nil)

		req := buildQuery(0x123C, "10-100-10-1-via-1.4via6.example.com", dnsTypeAAAA)
		resp := parseResponse(t, h.respond(req))

		if resp.rcode != dnsRcodeNameError {
			t.Fatalf("rcode = %d, want NXDOMAIN", resp.rcode)
		}
	})

	t.Run("malformed_query", func(t *testing.T) {
		t.Parallel()

		if resp := handler.respond([]byte{1, 2, 3}); resp != nil {
			t.Fatalf("short query response = %v, want nil", resp)
		}

		bad := buildQuery(0x123D, "10-100-10-1-via-1.4via6.example.com", dnsTypeAAAA)
		binary.BigEndian.PutUint16(bad[4:6], 0)
		resp := parseResponse(t, handler.respond(bad))

		if resp.rcode != dnsRcodeFormatError {
			t.Fatalf("rcode = %d, want FORMERR", resp.rcode)
		}
	})
}

func TestDNSServer(t *testing.T) {
	t.Parallel()

	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("finding free port: %v", err)
	}

	addr := probe.LocalAddr().String()
	_ = probe.Close()

	store := &routeStore{}
	store.Replace([]netip.Prefix{
		netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:1:a64:a00/120"),
	})

	handler := &dnsHandler{domain: "4via6.example.com", store: store, ttl: 30}

	server, err := startDNSServer(addr, handler)
	if err != nil {
		t.Fatalf("startDNSServer: %v", err)
	}
	defer server.Close()

	req := buildQuery(0x4321, "10-100-10-1-via-1.4via6.example.com", dnsTypeAAAA)
	want := netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:a64:a01")

	t.Run("udp", func(t *testing.T) {
		conn, err := net.DialTimeout("udp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial udp: %v", err)
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		if _, err := conn.Write(req); err != nil {
			t.Fatalf("udp write: %v", err)
		}

		respBytes := make([]byte, 512)
		n, err := conn.Read(respBytes)
		if err != nil {
			t.Fatalf("udp read: %v", err)
		}

		resp := parseResponse(t, respBytes[:n])
		if resp.aaaa != want {
			t.Fatalf("udp AAAA = %s, want %s", resp.aaaa, want)
		}
	})

	t.Run("tcp", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		out := make([]byte, 2+len(req))
		binary.BigEndian.PutUint16(out[0:2], uint16(len(req)))
		copy(out[2:], req)

		if _, err := conn.Write(out); err != nil {
			t.Fatalf("tcp write: %v", err)
		}

		var lengthBuf [2]byte
		if _, err := ioReadFull(conn, lengthBuf[:]); err != nil {
			t.Fatalf("tcp read length: %v", err)
		}

		respBytes := make([]byte, binary.BigEndian.Uint16(lengthBuf[:]))
		if _, err := ioReadFull(conn, respBytes); err != nil {
			t.Fatalf("tcp read response: %v", err)
		}

		resp := parseResponse(t, respBytes)
		if resp.aaaa != want {
			t.Fatalf("tcp AAAA = %s, want %s", resp.aaaa, want)
		}
	})
}

func ioReadFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n

		if err != nil {
			return total, err
		}
	}

	return total, nil
}
