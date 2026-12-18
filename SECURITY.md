# Security Policy

## Reporting a vulnerability

Do **not** open a public GitHub issue for a security vulnerability involving
credentials, memory safety, parser DoS, or remote code execution.

Report security issues privately via GitHub Private Vulnerability Reporting
(Security -> Advisories -> "Report a vulnerability" on the repository) or by
contacting the maintainer directly (see the commit history for the maintainer's
address). Include:

- affected version or commit hash;
- reproduction steps, configuration, or minimal input payload (with no real
  camera credentials, IPs, or captures);
- observed impact and any suggested mitigation.

You can expect an acknowledgement and coordination on a fix before public
disclosure.

## Supported versions

| Version | Security support |
|---|---|
| `v1.1.x` (current: `v1.1.0`) | Active |
| `main` (post-1.1 development) | Active |

## Threat model and v1 boundaries

V380 Restreamer is designed for a **trusted LAN or VPN** (such as WireGuard)
between the camera subnet and an NVR (Frigate, Home Assistant, VLC, ffmpeg):

- **No TLS; optional Digest auth.** Never expose `rtsp_port` or `http_port`
  to the public Internet or an untrusted network. The default `bind` is
  `127.0.0.1`; set `bind` (RTSP) and `http_bind` (HTTP/ONVIF, default `bind`)
  explicitly to a LAN/VPN interface and enforce firewall rules. Setting
  `auth_password_file` (with optional `auth_user`) enables RFC 2617 MD5
  Digest authentication for both RTSP and HTTP/ONVIF with one shared
  credential; without it both services are unauthenticated. SOAP
  WS-Security UsernameToken is not implemented. HTTP requests must carry a
  `Host` matching the listener's literal address (or `localhost` on
  loopback), blocking DNS rebinding, and ONVIF POSTs require
  `Content-Type: application/soap+xml` (415 otherwise), blocking browser
  simple-request CSRF. These checks are not authentication.
- **Legacy camera transport.** V380 cameras on TCP 8800 use an unauthenticated
  plaintext/AES-128-ECB protocol dictated by the camera firmware. Keep camera
  traffic on an isolated VLAN or trusted LAN.
- **No DNS and no cloud.** Camera addresses are IPv4 literals and listener
  bind addresses are IPv4 or IPv6 literals; the service makes no outbound
  Internet or vendor-cloud connections.
- **Credentials.** Passwords are never accepted on the command line or inline
  in `v380.conf`. Each `password_file` and `auth_password_file` must be a
  regular file (FIFOs and device nodes are rejected without blocking) with no
  group or other permission bits (e.g. `0600` or `0400`), 1..48 bytes, single
  line, no NUL bytes. Password buffers, random keys, tickets, and session
  values are zeroized with OpenSSL `OPENSSL_cleanse` after use and are never
  logged. Digest credentials are held in fixed buffers and wiped on shutdown.
- **Bounded parsers and queues.** Every network parser enforces explicit size
  and iteration bounds (no VLAs, no `alloca`, no recursion, no dynamic memory
  allocation after startup initialization):
  - Config: max 4096 lines, 1024 bytes/line, 16 cameras.
  - Camera frames: max 4096 fragments, 64 KiB/fragment, 8 MiB assembled frame,
    1 KiB audio frame, 2 s assembly timeout.
  - RTSP: max 64 clients, 32 per IP, 8 non-PLAYING per IP, 8 KiB head, 64
    headers, 64 KiB body, 200 requests/10 s rate limit, 10 s setup timeout
    (accept to PLAY, not extended by keepalives), 60 s idle timeout, 9 MiB
    video queue + 20 packet audio ring per client over a 64 MiB shared chunk
    pool.
  - HTTP/ONVIF: max 32 clients (4 per IP), 4 KiB request line, 8 KiB headers,
    64 KiB body, no chunked `Transfer-Encoding`, 10 s timeout; XML tokenizer caps depth at
    32, element/attribute names at 128 bytes, attributes at 16, text at 4 KiB,
    and rejects all DTD/ENTITY declarations and unknown entity references.
  - PTZ: gated on camera cmd 1168 capability byte 67, depth-8 queue, 5 cmd/s
    sliding-window rate limit, 500 ms default auto-stop.
- **Logging.** Repetitive lines are rate-limited per component/event/fields
  key (one per second, with a `suppressed=N` count on the next line). The
  default stderr sink is non-blocking once the service starts; lines dropped
  from a full journald pipe are counted and reported as `log_dropped` in the
  periodic server statistics.
- **Privilege separation.** Run as an unprivileged `v380` user with no root
  privileges and no Linux capabilities, under the hardened systemd unit
  (`packaging/systemd/v380-restreamer.service`); the installed
  `sysusers.d` entry (`packaging/sysusers/v380-restreamer.conf`) creates the
  user and group. See `docs/DEPLOYMENT.md`.
