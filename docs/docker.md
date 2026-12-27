# Docker Deployment

## Quick Start

```bash
mkdir -p config log
docker compose -f docker/docker-compose.yml up -d
```

On first run DNSieve auto-generates a default configuration file at
`./config/config.toml`. Stop the container, edit the file to customise
upstreams, ports, and other settings, then restart:

```bash
docker compose -f docker/docker-compose.yml stop
# edit ./config/config.toml
docker compose -f docker/docker-compose.yml up -d
```

> [!IMPORTANT]
> Create the `config` and `log` directories before the first run. The
> container user (UID 1000) must be able to write to them -- on macOS or
> with a different host UID, run `sudo chown -R 1000:1000 config log`.

The generated `config.toml` is readable by its owner only (mode 0600),
because it can hold a TLS private key (`downstream.tls.key_base64`). It is
owned by UID 1000, so if your host account has another UID, edit it with
`sudo`, or run `sudo chmod 644 config/config.toml` if it holds no private
key and you prefer it readable by everyone on the host.

## Default Ports

| Protocol | Default port | Standard port | Config key              |
|----------|-------------|---------------|-------------------------|
| DNS      | 5353        | 53            | `[downstream.plain]`    |
| DoT      | 8853        | 853           | `[downstream.dot]`      |
| DoH      | 4433        | 443           | `[downstream.doh]`      |

The defaults are above 1024, so the container needs no capabilities. To
serve clients on a standard port, map it on the host and keep the
container's port, e.g. `"53:5353/udp"` and `"53:5353/tcp"` under `ports:` in
`docker/docker-compose.yml`. Only if you change the port in `config.toml` to
one below 1024 does the container need `cap_add: NET_BIND_SERVICE`.

DoT and DoH are off: enable them in `config.toml` with a
[certificate](configuration.md#listener-certificate), and uncomment their
port mappings in the compose file.

## Security

With the compose file, the container runs as a non-root user (`dnsieve`,
UID 1000) with a read-only root filesystem and all Linux capabilities dropped:

| Control                          | Effect                                                           |
|----------------------------------|------------------------------------------------------------------|
| Non-root user (UID 1000)         | Process has no root access inside the container.                 |
| `cap_drop: ALL`                  | No Linux capabilities (including NET_BIND_SERVICE by default).   |
| `read_only: true`                | Container filesystem is read-only; only volumes and tmpfs can be written. |
| `security_opt: no-new-privileges`| Prevents privilege escalation via setuid executables.            |

## Client Access Control

Published container ports bypass host firewall rules such as ufw and
firewalld, so DNSieve's own [access control](configuration.md#access-control-access_control)
is what keeps it from being an open resolver. With the default bridge network
and published ports, DNSieve sees LAN clients by their own private addresses
and queries from the Docker host itself as the bridge gateway (`172.17.0.1` or
similar); both are in the default allow list. A client on a public address is
refused unless you add its network to `access_control.allow`.

## GHCR (GitHub Container Registry)

### Linux images

```
ghcr.io/secu-tools/dnsieve:latest
ghcr.io/secu-tools/dnsieve:<version>
```

Multi-arch: `linux/amd64`, `linux/arm64`, `linux/arm/v7`,
`linux/386`, `linux/ppc64le`, `linux/s390x`, `linux/riscv64`.

### Windows images

```
ghcr.io/secu-tools/dnsieve:latest-windows-ltsc2022
ghcr.io/secu-tools/dnsieve:<version>-windows-ltsc2022
```

Windows images are built for `windows/amd64` (Windows Server 2022 LTSC).
For `windows/arm64`, build locally using `docker/Dockerfile.windows`:

```powershell
docker build --platform windows/arm64 --build-arg TARGETARCH=arm64 `
  -f docker/Dockerfile.windows -t dnsieve-windows-arm64 .
```

## Running Directly

```bash
mkdir -p config log
docker run -d \
  --name dnsieve \
  --user 1000:1000 \
  -p 5353:5353/udp -p 5353:5353/tcp \
  -v $(pwd)/config:/app/config \
  -v $(pwd)/log:/app/log \
  --cap-drop ALL \
  --read-only \
  --tmpfs /tmp \
  --security-opt no-new-privileges \
  --restart on-failure \
  ghcr.io/secu-tools/dnsieve:latest
```

## Building the Image Locally

```bash
docker build -f docker/Dockerfile -t dnsieve .

# With version info
docker build -f docker/Dockerfile --build-arg VERSION=1.0.0 --build-arg BUILD_NUMBER=42 -t dnsieve .
```

## Image Details

- **Base:** `alpine:3.25`
- **User:** `dnsieve` (UID 1000, non-root), selected with `user:` in the
  compose file or `--user 1000:1000`; without it the container runs as root
- **Working directory:** `/app`
- **Ports:** 5353/udp, 5353/tcp, 8853/tcp, 4433/tcp
- **Volumes:** `/app/config` (config), `/app/log` (logs)

## Restart Policy

The compose file uses `restart: unless-stopped`: the container restarts
automatically after a crash or host reboot, but stays down after an explicit
`docker stop` / `docker compose stop`.

## Environment Variables

| Variable | Description                             |
|----------|-----------------------------------------|
| `TZ`     | Timezone for log timestamps (default: UTC) |

## Statistics

To see the [statistics report](logging.md#statistics-report) while the
container runs:

```bash
docker kill --signal=USR1 dnsieve && docker logs --tail 20 dnsieve
```

## Health Check

The compose file includes a health check that queries `example.com` via the
DNS server:

```yaml
healthcheck:
  test: ["CMD", "nslookup", "example.com", "127.0.0.1:5353"]
  interval: 30s
  timeout: 5s
  retries: 3
  start_period: 10s
```

