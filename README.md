# headscale-4via6-dns

A 4via6 DNS sidecar for Headscale (prototype).

A small standalone DNS responder that gives 4via6 subnet hosts names under a
custom DNS domain without changing the Tailscale client. It answers
MagicDNS-style names of the form:

```text
<ipv4-with-dashes>-via-<site-id>.<domain>
```

For example, with `dns.base_domain: example.com`, `10.100.10.1` in site
ID `1` resolves as:

```text
10-100-10-1-via-1.example.com AAAA fd7a:115c:a1e0:b1a:0:1:a64:a01
```

Resolution is restricted to 4via6 routes that Headscale currently serves:
only routes in each node's `subnetRoutes` (the primary/active route set from
`GET /api/v1/node`) are loaded. The sidecar polls Headscale; a withdrawn,
unapproved or unserved route stops resolving on the next poll.

This is a standalone companion project for Headscale; it does not modify any
Headscale code. Headscale only needs its existing `/api/v1/node` API and
`dns.nameservers.split` split DNS configuration. The prototype was tested
against Headscale v0.29.9 with Tailscale clients. It has not been adopted or
merged upstream.

## How it works

1. Poll Headscale's `/api/v1/node` endpoint with an API key.
2. Keep only valid 4via6 route prefixes in `fd7a:115c:a1e0:b1a::/64` from
   active route fields (`subnetRoutes`/`servingRoutes`, or the intersection of
   advertised and approved route fields).
3. Serve DNS over UDP and TCP on port 53 for the configured domain.
4. Decode `Q-R-S-T-via-X` labels to their 4via6 address and return an `AAAA`
   answer only when that address falls inside an active route prefix.
   `A` queries return `NOERROR` with an empty answer; unknown names under the
   domain return `NXDOMAIN`; other domains return `REFUSED`.

The sidecar is stateless: it does not know or probe LAN hosts, and it does not
enumerate subnet addresses. Any hostname in an active route can therefore be
resolved on demand without adding per-host records to Headscale.

## Run

Build with Go 1.27.5 (the prototype has no third-party dependencies):

```sh
go build -o 4via6-dns .
```

Set the required options through flags or environment variables:

```sh
HEADSCALE_URL="https://headscale.example.net" \
HEADSCALE_API_KEY="<api-key>" \
DOMAIN="example.com" \
LISTEN_ADDR=":53" \
./4via6-dns
```

| Flag | Environment | Default | Description |
| --- | --- | --- | --- |
| `-listen` | `LISTEN_ADDR` | `:53` | UDP and TCP listen address |
| `-domain` | `DOMAIN` | required | DNS suffix this sidecar is authoritative for |
| `-headscale-url` | `HEADSCALE_URL` | required | Headscale base URL |
| `-api-key` | `HEADSCALE_API_KEY` | required | Headscale API key (`headscale apikeys create`) |
| `-ca-cert` | `CA_CERT` | | optional PEM CA bundle for Headscale TLS |
| `-poll-interval` | `POLL_INTERVAL` | `30s` | route refresh interval (minimum 1s) |
| `-ttl` | `TTL` | `30s` | TTL of synthesized AAAA answers (minimum 1s) |

The API key must be able to read nodes (`GET /api/v1/node`). The sidecar only
needs outbound HTTPS access to Headscale.

## Headscale configuration

Route queries for your domain to the sidecar with split DNS. You can point
`dns.nameservers.split` at `dns.base_domain` itself so 4via6 names live directly
under your MagicDNS domain:

```yaml
dns:
  base_domain: example.com
  nameservers:
    split:
      example.com:
        # Tailnet address where the sidecar listens on UDP/TCP 53.
        - fd7a:115c:a1e0::1234
```

With this configuration, the Tailscale client still answers exact MagicDNS node
names and `dns.extra_records` locally from its host map; other names under
`dns.base_domain` are forwarded to the sidecar, which answers `AAAA` for
`<Q-R-S-T-via-X>.<domain>` inside active 4via6 routes and `NXDOMAIN` for other
names. This works on Headscale v0.29.9 and current Tailscale clients (verified
with real clients). A dedicated split domain outside `dns.base_domain` also
works if you prefer not to route the base domain itself to the sidecar.

The sidecar must be reachable at that address on port 53 from tailnet clients
(UDP and TCP), including Headscale ACLs.

## Hardening and rootless deployment

The sidecar is stateless: it writes no files, uses no volumes, and needs no
Linux capabilities. `Containerfile` builds a distroless static image
(`gcr.io/distroless/static-debian12:nonroot`, no shell) containing the static
binary and CA bundle, and runs as uid/gid `65534:65534`.

`4via6-dns-seccomp.json` is an allowlist seccomp profile (`SCMP_ACT_ERRNO` /
`ENOSYS` default) covering syscalls traced from startup, HTTPS route polling,
UDP/TCP DNS queries, and graceful shutdown, plus a small set of safe Go
runtime/network syscalls. It does not allow mount, unshare, setns, ptrace, bpf,
keyctl, io_uring, perf_event_open, chmod/chown, or other filesystem
metadata-mutating syscalls.

Example rootless Podman invocation:

```sh
podman run -d --name 4via6-dns \
  --read-only \
  --user 65534:65534 \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --security-opt seccomp=4via6-dns-seccomp.json \
  --sysctl net.ipv4.ip_unprivileged_port_start=53 \
  -e LISTEN_ADDR=:53 \
  -e DOMAIN=example.com \
  -e HEADSCALE_URL=https://headscale.example.net \
  --env-file 4via6-dns.env \
  -p 53:53/udp -p 53:53/tcp \
  4via6-dns:latest
```

Put `HEADSCALE_API_KEY` in an `0600` env file rather than on the command line.
`--sysctl net.ipv4.ip_unprivileged_port_start=53` lets the non-root process bind
port 53 inside the container without adding `CAP_NET_BIND_SERVICE`. Do not
publish port 53 publicly; attach/expose the resolver on the tailnet address
expected by `dns.nameservers.split`.

Quadlet equivalent:

```ini
[Container]
Image=localhost/4via6-dns:latest
User=65534:65534
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
SeccompProfile=/path/to/4via6-dns-seccomp.json
Sysctl=net.ipv4.ip_unprivileged_port_start=53
Environment=LISTEN_ADDR=:53
Environment=DOMAIN=example.com
Environment=HEADSCALE_URL=https://headscale.example.net
EnvironmentFile=/path/to/4via6-dns.env
# Add Network=/PublishPort= as appropriate for the tailnet address.
```

## Container image

A multi-arch (`linux/amd64`, `linux/arm64`) prototype image is published to
GitHub Container Registry:

```sh
docker pull ghcr.io/pedrompcaetano/headscale-4via6-dns:latest
```

It is built and pushed from this repository by
`.github/workflows/image.yml` on `main`.

## Test

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build -o /tmp/4via6-dns .
```

Query the sidecar directly, for example:

```sh
dig @fd7a:115c:a1e0::1234 10-100-10-1-via-1.example.com AAAA
```

## Prototype limitations

- Currently reads Headscale's v1 node API (`/api/v1/node`), matching
  Headscale v0.29.x. A production implementation should be updated for API v2
  or integrated into Headscale.
- Plain DNS only (UDP/TCP); no DNSSEC, TSIG, DoH or DoT.
- Polling delay: a route change is visible after at most `poll-interval`
  (plus DNS cache TTL on clients).
- Split DNS must be reachable and trusted; the Tailscale client sends the
  query to the configured resolver address.

## License

BSD-3-Clause; see [LICENSE](LICENSE).
