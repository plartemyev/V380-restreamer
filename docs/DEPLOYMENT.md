# Deployment Guide

This guide covers building, installing, sandboxing, and operating
`v380-restreamer` on Linux. See `docs/CONFIGURATION.md` for every config key
and `SECURITY.md` for the threat model.

## 1. Building and installing

Requirements: Linux (kernel 5.10+), GCC >= 14 or Clang >= 18, glibc >= 2.43
(for C23 `memset_explicit`), Meson >= 1.6, Ninja, and OpenSSL `libcrypto` >= 3.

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
- `/usr/lib/systemd/system/v380-restreamer.service` (override with
  `-Dsystemd_unit_dir=...`)
- `/usr/share/man/man1/v380-restreamer.1`
- `/usr/share/doc/v380-restreamer/v380-restreamer.conf.example`

## 2. Service user and credentials

Create a dedicated unprivileged system user and group (no login shell, no home
directory):

```bash
sudo useradd --system --no-create-home --shell /usr/bin/nologin v380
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
`v380:v380` with `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`,
`ProtectSystem=strict`, `ProtectHome`, `ProtectKernelTunables`,
`ProtectKernelModules`, `ProtectControlGroups`,
`RestrictAddressFamilies=AF_INET`, `RestrictNamespaces`, `LockPersonality`,
`MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`, and `UMask=0077`.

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

### Reloading configuration

In v1, `SIGHUP` performs the same graceful shutdown as `SIGTERM` (exit 0).
Because the systemd unit sets `Restart=always`, `systemctl restart` (or sending
`SIGHUP`) cleanly restarts the process with the updated configuration. Always
run `--check` before restarting.

## 4. Network and firewall

Version 1 has **no TLS and no RTSP/HTTP authentication**. Bind `bind` in
`[server]` to your LAN or WireGuard IPv4 address rather than `0.0.0.0` when
possible, and restrict access with your firewall:

- **Outbound (service -> cameras)**: TCP `8800` (or per-camera `port`) to the
  configured camera IPv4 addresses only. Cameras should be on an isolated VLAN
  with no Internet access.
- **Inbound (NVR / players -> service)**:
  - TCP `rtsp_port` (default `8554`) from trusted NVR/player hosts. TCP
    interleaved RTSP (`-rtsp_transport tcp`) needs no additional ports.
  - If clients use unicast UDP RTSP, allow ephemeral UDP port pairs negotiated
    at `SETUP` between the service and trusted clients.
  - TCP `http_port` (default `8080`) from trusted NVR/monitoring hosts for
    `/healthz`, `/readyz`, `/metrics`, and ONVIF SOAP endpoints.

## 5. NVR, monitoring, and health checks

- **RTSP URLs**: `rtsp://<host>:<rtsp_port>/cam/<camera-name>/<sd|hd>`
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
  (no auth in v1). `GetProfiles` and `GetStreamUri` advertise one profile per
  configured camera quality (`<name>_sd`, `<name>_hd`), matching SDP audio
  availability and gating PTZ on the camera's cmd 1168 capability byte.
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
