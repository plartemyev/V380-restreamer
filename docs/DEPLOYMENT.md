# Deployment Guide

This guide covers building, installing, sandboxing, and operating
`v380-restreamer` on Linux. See `docs/CONFIGURATION.md` for every config key
and `SECURITY.md` for the threat model.

## 1. Building and installing

Requirements: Linux (kernel 5.10+), GCC >= 14 or Clang >= 18, Meson >= 1.6,
Ninja, and OpenSSL `libcrypto` >= 3.

```bash
meson setup build --prefix=/usr --buildtype=release
meson compile -C build
meson test -C build
sudo meson install -C build
```

For distro packaging or staged verification, pass `DESTDIR`:

```bash
DESTDIR="$PWD/tmp/stage" meson install -C build --no-rebuild
```

Installed files (with `--prefix=/usr`):

- `/usr/bin/v380-restreamer`
- `/usr/lib/systemd/system/v380-restreamer.service` (override the directory
  with `-Dsystemd_unit_dir=...`)
- `/usr/lib/sysusers.d/v380-restreamer.conf`
- `/usr/share/man/man1/v380-restreamer.1`
- `/usr/share/doc/v380-restreamer/v380-restreamer.conf.example`

## 2. Service user and credentials

With systemd, the installed `sysusers.d` entry creates the dedicated
unprivileged system user and group `v380` (no login shell, no home directory).
`systemd-sysusers` applies it at boot or package installation; to apply it
immediately after installing:

```bash
sudo systemd-sysusers
```

Without `systemd-sysusers` (for example on an existing installation), create
the user and group manually:

```bash
sudo useradd --system --no-create-home --shell /usr/bin/nologin v380
```

Create the configuration directory:

```bash
sudo install -d -o root -g v380 -m 0750 /etc/v380-restreamer
```

Copy the example configuration and create one password file per camera (or
share one across cameras with identical passwords):

```bash
sudo install -o root -g v380 -m 0640 \
    /usr/share/doc/v380-restreamer/v380-restreamer.conf.example \
    /etc/v380-restreamer/v380.conf
# Edit /etc/v380-restreamer/v380.conf with vim
sudo install -o v380 -g v380 -m 0600 /dev/null /etc/v380-restreamer/front.password
# Write the single-line camera password into front.password (1..48 bytes)
```

Validate configuration and password-file permissions as the `v380` user before
starting the service:

```bash
sudo -u v380 v380-restreamer --config /etc/v380-restreamer/v380.conf --check
```

The example `bind` is loopback `127.0.0.1`. For viewers on other hosts, set
`bind` to the RTSP LAN/VPN address and optionally `http_bind` to a different
HTTP/ONVIF address; both accept IPv4 or IPv6 literals, and `::` listens
dual-stack.

To require authentication for RTSP and HTTP/ONVIF, create a shared auth
password file and add `auth_user` (optional, default `v380`) and
`auth_password_file` under `[server]`:

```bash
sudo install -o v380 -g v380 -m 0600 /dev/null /etc/v380-restreamer/auth.password
# Write the single-line Digest password into auth.password (1..48 bytes)
```

### Optional: systemd `LoadCredential=`

Instead of storing password files owned by `v380:v380`, you can keep them
`0600 root:root` and deliver them via a systemd drop-in:

```ini
# /etc/systemd/system/v380-restreamer.service.d/credentials.conf
[Service]
LoadCredential=camera-front:/etc/v380-restreamer/front.password
```

Then set `password_file = /run/credentials/v380-restreamer.service/camera-front`
in `v380.conf`.

## 3. systemd service and sandboxing

The installed unit (`/usr/lib/systemd/system/v380-restreamer.service`) runs as
`v380:v380` with `CapabilityBoundingSet=`, `NoNewPrivileges`, `PrivateTmp`,
`PrivateDevices`, `PrivateUsers`, `ProtectSystem=strict`, `ProtectHome`,
`ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`,
`ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
`ProtectProc=invisible`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
`RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`,
`LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`,
`SystemCallFilter=@system-service`, and `UMask=0077`.

Enable and start it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now v380-restreamer.service
sudo systemctl status v380-restreamer.service
journalctl -u v380-restreamer.service -f
```

Inspect the unit's security posture with:

```bash
systemd-analyze verify /usr/lib/systemd/system/v380-restreamer.service
systemd-analyze security v380-restreamer.service
```

The unit uses `Type=notify` with `WatchdogSec=30s`: the service sends
`READY=1` once its listeners are up and pings the systemd watchdog from its
event loop; systemd restarts it if the loop stops responding.

### Memory and virtual-address reservation

Start-up reserves virtual address space for the fixed-capacity data
structures: the shared RTSP chunk pool (64 MiB) and an 8 MiB frame assembly
buffer for every configured camera stream. The maximum configuration (16
cameras, two streams each) therefore reserves about 320 MiB of virtual
memory; a camera configured with one stream reserves 8 MiB. The pages are
touched lazily, so RSS is only about 17-30 MiB in normal operation. With
`vm.overcommit_memory=2` or on a 512 MB device, make sure the overcommit
policy permits the reservation, or configure fewer streams.

### Reloading configuration

`systemctl reload v380-restreamer` (or `kill -HUP`) reloads the configuration
in place. The new file is parsed and validated first; an invalid file is
logged as `reload_failed` and the running configuration stays active. A valid
file restarts the listeners and camera sessions with the new settings, so RTSP
clients see a short interruption; run `--check` before reloading to catch
mistakes.

## 4. Network and firewall

Version 1 has **no TLS**; authentication is optional RFC 2617 MD5 Digest
(shared `auth_user`/`auth_password_file` credentials for RTSP and HTTP/ONVIF).
Without `auth_password_file` both services are unauthenticated. The default
`bind` is `127.0.0.1`; set `bind` (RTSP) and optionally `http_bind`
(HTTP/ONVIF, default `bind`) to your LAN or WireGuard IPv4 or IPv6 address
(`::` serves both families), enable Digest auth when clients support it, and
restrict access with your firewall. HTTP requests must use the listener's
literal address (bracketed for IPv6) or `localhost` on loopback in the `Host`
header; DNS names are not accepted by the DNS-rebinding guard.

- **Outbound (service -> cameras)**: TCP `8800` (or per-camera `port`) to the
  configured camera IPv4 addresses only. Cameras should be on an isolated VLAN
  with no Internet access.
- **Inbound (NVR / players -> service)**:
  - TCP `rtsp_port` (default `8554`) from trusted NVR/player hosts. TCP
    interleaved RTSP (`-rtsp_transport tcp`) needs no additional ports.
  - If clients use unicast UDP RTSP, allow ephemeral UDP port pairs negotiated
    at `SETUP` between the service and trusted clients.
  - TCP `http_port` (default `8080`) on `http_bind` from trusted
    NVR/monitoring hosts for `/healthz`, `/readyz`, `/metrics`, and ONVIF
    SOAP endpoints.

## 5. NVR, monitoring, and health checks

When `auth_password_file` is set, every HTTP endpoint below (including
`/healthz`, `/readyz` and `/metrics`) also requires Digest credentials.

- **RTSP URLs**: `rtsp://<host>:<rtsp_port>/cam/<camera-name>/<sd|hd>`;
  when Digest auth is enabled use `rtsp://<user>:<password>@<host>:...` or
  the player's RTSP user/password options (`cvlc` needs
  `--rtsp-user`/`--rtsp-pwd`).
  - Prefer `stream_mode = always` for 24/7 NVRs (Frigate, ZoneMinder) so the
    stream stays warm and `/readyz` stays `200`; use `stream_mode = on_demand`
    for occasional viewing (streams disconnect 5 s after the last client
    leaves).
  - For Frigate/FFmpeg, prefer TCP transport (`-rtsp_transport tcp`). The
    stream is stamped with the camera's capture clock, so the jitter-driven
    `non monotonically increasing dts to muxer` message of FFmpeg's CLI does
    not appear on a camera whose clock the service can use; `-c:v copy` or
    `-fps_mode vfr` avoid it in any case.
- **ONVIF**: point your NVR at `http://<host>:<http_port>/onvif/device_service`
  using the configured literal address (bracketed for IPv6, or `localhost` locally); when
  `auth_password_file` is set supply the Digest credentials configured as
  `auth_user`/`auth_password_file`. `GetProfiles` and `GetStreamUri` advertise
  one profile per configured camera quality (`<name>_sd`, `<name>_hd`),
  matching SDP audio availability and gating PTZ on the camera's cmd 1168
  capability byte.
- **Health & readiness**:
  - `GET /healthz`: `200 OK` while the process is alive.
  - `GET /readyz`: `200 OK` when at least one configured stream is `STREAMING`,
    else `503 Service Unavailable`.
- **Prometheus**: scrape `GET http://<host>:<http_port>/metrics`. Labels use
  camera names (`camera="<name>"`, `stream="sd|hd"`), never device IDs.

## 6. Non-systemd supervision

Run in the foreground as the unprivileged `v380` user under `runit`, `s6`,
`supervisord`, or a container:

```bash
v380-restreamer --config /etc/v380-restreamer/v380.conf --foreground
```

Configure the supervisor to stop with `SIGTERM` and allow at least 5 seconds
for clean teardown.
