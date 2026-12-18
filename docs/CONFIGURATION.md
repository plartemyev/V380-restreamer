# Configuration

Normative format: `ARCHITECTURE.md` section 13.1. The parser is a strict INI subset:
unknown keys or sections, duplicates, and malformed lines are errors reported
with file and line. There are no includes, no environment expansion, and no
multiline values.

## Example

```ini
[server]
bind = 127.0.0.1          # set to the LAN/VPN IPv4 or IPv6 to serve other hosts
# http_bind = 127.0.0.1
rtsp_port = 8554
http_port = 8080
log_level = info
stream_mode = on_demand
# auth_user = v380
# auth_password_file = /etc/v380-restreamer/auth.password

[camera front]
id = <device-id>
ip = 192.0.2.10
port = 8800
username = <device-id>
password_file = /etc/v380-restreamer/front.password
streams = sd,hd
audio = on
```

## Sections and keys

### [server] (optional; defaults shown)

| Key | Values | Default |
|---|---|---|
| `bind` | IPv4 or IPv6 literal (RTSP listener; `::` dual-stack) | `127.0.0.1` |
| `http_bind` | IPv4 or IPv6 literal (HTTP/ONVIF listener) | `bind` |
| `rtsp_port` | 1..65535 | `8554` |
| `http_port` | 1..65535 | `8080` |
| `log_level` | `debug`, `info`, `warn`, `error` | `info` |
| `stream_mode` | `on_demand`, `always` | `on_demand` |
| `auth_user` | `[A-Za-z0-9._@-]`, 1..32 bytes | `v380` when auth is enabled |
| `auth_password_file` | path, 1..1023 bytes | unset (authentication disabled) |

`bind` selects the RTSP listen address and defaults to loopback `127.0.0.1`.
Set it to the LAN or WireGuard IPv4 or IPv6 address to serve other hosts; an
IPv6 wildcard `::` listens dual-stack for both address families. `http_bind`
optionally listens for HTTP/ONVIF on a different address; when omitted it
equals `bind`.

Setting `auth_password_file` enables optional RFC 2617 MD5 Digest
authentication for both RTSP and HTTP/ONVIF using the shared `auth_user`
credential (default `v380`). The file follows the same password-file rules
as camera passwords below. `auth_user` without `auth_password_file` is an
error; omitting `auth_password_file` leaves both services unauthenticated.

`stream_mode = on_demand` (default) leaves every configured camera stream
`IDLE` until an RTSP client requests it (`DESCRIBE` or `SETUP`), keeping
unwatched cameras untouched; once the last client disconnects, the stream
lingers for 5 s (covering the `DESCRIBE` to `SETUP` transition and quick
player reconnects) before closing the camera connection and returning to
`IDLE`. `stream_mode = always` connects every configured camera stream at
startup and keeps it running continuously for NVRs.

### [camera <name>] (at least one required, max 16)

Camera names are 1..64 characters of `[A-Za-z0-9_-]`, starting with a letter
or digit; they appear in RTSP URLs and log fields.

| Key | Values | Required |
|---|---|---|
| `id` | decimal, 1..4294967295 | yes |
| `ip` | IPv4 unicast literal (no DNS; `0.0.0.0` and broadcast rejected) | yes |
| `port` | decimal, 1..65535 | no; defaults to `8800` |
| `username` | 1..32 printable ASCII, no spaces | no; defaults to `id` |
| `password_file` | path, 1..1023 bytes | yes |
| `streams` | unique subset of `sd,hd`, at least one | yes |
| `audio` | `on`, `off` (default `on`) | no |
| `ptz_step` | `on`, `off` (default `off`) | no |

Duplicate camera names and duplicate device ids are errors.

The camera sends audio regardless of the cmd 301 audio selector, so
`audio = off` keeps the media session but discards type-`0x1a` frames locally
and omits the PCMA track from SDP and ONVIF.

`ptz_step` changes how ONVIF PTZ moves behave, and only matters for a camera
that advertises PTZ capability (`ptz=1` in its `auth_ok` log line). The motor
has a single speed: with the default `off`, a `ContinuousMove` keeps the camera
moving for as long as the client asks (its `Timeout`, 500 ms when omitted),
like the app's press-and-hold. With `ptz_step = on` every move is cut to one
300 ms step, about 32 px at 720p on the tested camera, whatever `Timeout` was
requested, so one press is one small nudge and the camera stops by itself.

## Streams

Each configured camera quality is published over RTSP (H.264 video plus the
PCMA audio track when `audio = on`):

```
rtsp://<bind>:<rtsp_port>/cam/<camera-name>/<sd|hd>
```

For a `bind` of `192.0.2.1`: `rtsp://192.0.2.1:8554/cam/front/sd` and
`rtsp://192.0.2.1:8554/cam/front/hd`; for an IPv6 address use brackets, e.g.
`rtsp://[2001:db8::10]:8554/cam/front/sd` (or with `username:password@`
when Digest authentication is enabled). Both TCP
interleaved and unicast UDP transport are accepted. Without
`auth_password_file`, bind to a trusted interface, a VPN, or a firewall and
allow `rtsp_port`/tcp (and, for UDP clients, the ephemeral server port pair
they negotiate) only from trusted hosts.

The `http_bind` address on `http_port` serves `/healthz`, `/readyz`,
Prometheus `/metrics`, and ONVIF SOAP 1.2 POST endpoints
(`/onvif/device_service`, `/onvif/media_service`, `/onvif/ptz_service`).
HTTP requests must carry a `Host` header naming the connection's literal
IPv4 or bracketed IPv6 address (or `localhost` when connected over loopback);
other Host values get `403 Forbidden`, blocking DNS rebinding. ONVIF POSTs require
`Content-Type: application/soap+xml` (415 otherwise). When
`auth_password_file` is set, every HTTP endpoint requires HTTP Digest
authentication (401 with a `WWW-Authenticate` challenge otherwise). Without
it, allow `http_port`/tcp only from trusted hosts as well.

## Syntax rules

- `key = value`, one per line; whitespace around keys and values is trimmed.
- Sections are `[server]` and `[camera <name>]`; keys before any section are
  an error.
- Comments start at `#` when the line begins with one (after whitespace) or
  when preceded by whitespace. `#` inside a value without preceding
  whitespace is kept.
- Both LF and CRLF line endings are accepted.
- Lines longer than 1024 bytes, embedded NUL bytes, and files with more than
  4096 lines are rejected. The config file itself must be a regular file;
  FIFOs and device nodes are rejected without blocking.
- Decimal fields accept digits only (no sign, no `+`); ports must be in
  1..65535, and `rtsp_port` and `http_port` must differ.

## Password files

The same rules apply to every camera `password_file` and to the optional
`auth_password_file`:

- The file must be a regular file with no permissions for group or other
  (for example modes `0600` or `0400`). FIFOs and other non-regular files are
  rejected immediately, so validation never blocks.
- It must contain exactly one line: the password after trimming CR/LF.
  1..48 bytes, no NUL bytes; an empty password is an error. The 48-byte cap is
  the cmd 1167 password-envelope plaintext size; longer passwords are rejected
  rather than truncated.
- Multiple cameras may reference the same password file.
- Passwords never appear on the command line or in the config file, and they
  are zeroized when the configuration is released.
- systemd deployments may alternatively use `LoadCredential=`; point
  `password_file` or `auth_password_file` at the credential path.

## Command line

```
v380-restreamer --config <path> [--log-level <level>] [--foreground]
v380-restreamer --config <path> --check
v380-restreamer --version
v380-restreamer --help
```

- `--check` parses the config and reads every password file, prints a summary
  (no secrets), and exits 0 on success, 1 on failure. No network is touched.
- Option values must be non-empty; `--config=` and `--log-level=` are errors.
- `--log-level` overrides `log_level` from the config.
- `--foreground` is accepted; the service always runs in the foreground (no
  daemonization; run it under systemd or a supervisor).
- Exit code is 1 for usage/config errors and nonzero if the event loop fails;
  a clean shutdown on SIGTERM/SIGINT exits 0.
