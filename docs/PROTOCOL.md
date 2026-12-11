# V380 LAN Wire Protocol (Normative Notes)

This document is the clean-room specification used by V380 Restreamer. It is
derived from packet captures and observed device behavior. It contains no
device IDs, IP addresses, passwords, hostnames, or capture files.

All multi-byte integers are little-endian unless stated otherwise. Offsets are
decimal. Fields not listed are zero/reserved in the tested firmware.

Terminology:

- **decoder** - this service.
- **camera** - the V380 LAN endpoint on TCP 8800.
- **auth ticket** - opaque 32-bit value returned by command 1168.
- **session** - opaque 32-bit value returned by command 1168.

## 1. Transport

- TCP, IPv4, port 8800 (default; configurable per camera).
- Several independent TCP connections are used: authentication, prelogin, and
  media.
- No TLS. The protocol is for a trusted LAN or VPN.
- No DNS. Use an IPv4 literal.

## 2. Discovery (optional, not required)

The camera may answer a UDP probe, but many firmware builds do not. The
service must work with a configured IP and must not depend on discovery.

Probe packet (UDP to port 10008):

```
"NVDEVSEARCH^100"                 15 bytes, ASCII
"NVGROUPSEARCH^100^<1..9>"        19 bytes, ASCII; one random digit per scan
```

Listen on UDP 10009. A response may start with:

```
"NVDEVRESULT^100^..."    old platform
"NVDEVRESULT^200^..."    old platform
"NVDEVRESULT^300^..."    new platform
```

Do not send discovery bursts. If discovery is implemented as a separate tool,
limit it to one probe per second per interface and stop after a short timeout.
Fixed configuration is the supported deployment path.

## 3. Authentication: cmd 1167 / 1168

Open a TCP connection to the camera and send a 520-byte cmd 1167.

### 3.1 Request

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `1167` |
| 4 | 4 | `120` |
| 8 | 1 | `0x1f` |
| 9 | 4 | login sub-type: `1` in tested LAN clients; the Android app uses `10` |
| 13 | 4 | device ID |
| 17 | 32 | ASCII timestamp `YYYY-MM-DD HH:MM:SS`; optional/zero in some clients |
| 49 | 32 | username, normally the device ID |
| 81 | 16 | random key (ASCII alphanumeric) |
| 97 | 48 | encrypted password |
| 145 | 375 | zero padding |

The password field is 64 bytes total: `random_key || encrypted_password`.

Password envelope (tested working construction):

1. Generate 16 random ASCII characters from `[A-Za-z0-9]`.
2. Create a zeroed 48-byte buffer and copy at most 48 password bytes into it.
3. AES-128-ECB encrypt the 48-byte buffer with the 16-byte key
   `macrovideo+*#!^@` (no padding).
4. AES-128-ECB encrypt the same 48-byte buffer with the random key (no padding).
5. Send `random_key` at +81 and the 48-byte encrypted block at +97.

The Android Java helper uses PKCS#5 padding for its two AES passes and stores a
shorter result; the camera accepted both forms in tests. The no-padding 48-byte
form above is the construction used by the tested LAN client and is the
normative form for this project.

### 3.2 Response

Read exactly 256 bytes.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `1168` |
| 4 | 4 | login result |
| 8 | 4 | result value |
| 12 | 1 | device version (`31` in tested v31 firmware) |
| 13 | 4 | auth ticket |
| 17 | 4 | session |
| 21 | 1 | device type |
| 22 | 1 | camera type |
| 23 | 2 | vendor ID |
| 25 | 1 | domain-exists flag |
| 26 | 32 | domain string (not needed for LAN) |
| 58 | 1 | record/device ID? (model-specific) |
| 59 | 4 | device ID |
| 63 | 1 | channel count |
| 64 | 1 | audio capability |
| 66 | 1 | speak capability |
| 67 | 1 | PTZ capability |
| 68 | 1 | reverse capability |
| 69 | 1 | PTZ-X capability |
| 70 | 1 | PTZ-X count |
| 71 | 32 | capability/settings block |

Capability/settings block (offsets within the 32-byte block):

| Offset | Field |
|---:|---|
| 7 | light status bits (`value & 3`) |
| 8 | voice result |
| 9 | starlight status |
| 10 | motion tracking status |
| 11 | sensitivity |
| 12 | zoom |
| 13 | topology flag |
| 14 | PTZ type |
| 15 | battery status |
| 16 | network frequency point |
| 17 | thermal data |
| 18 | PTZ type / model-specific |

Error results:

| Result | Meaning |
|---:|---|
| `1001` | success |
| `1011` | invalid username |
| `1012` | invalid password |
| `1018` | invalid device ID |
| other | camera-specific failure; log and back off |

The auth ticket is required by the media login. Treat it as opaque; do not
assume it is stable across connections or sessions.

## 4. Prelogin: cmd 377 / 477 (separate connection)

Open a **new** TCP connection to the camera. Send 256 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `377` |
| 4 | 4 | device ID |
| 8 | 4 | auth ticket |
| 12 | 244 | zero padding |

Read 16 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `477` |
| 4 | 4 | result `1001` on success |
| 8 | 8 | reserved |

Close this connection after the response. Do not send the media login on this
connection. The camera can answer the media login without the prelogin but may
never start frames; perform the prelogin first.

## 5. Media login: cmd 301 / 401

Open another new TCP connection. Send 256 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `301` |
| 4 | 4 | device ID |
| 8 | 4 | reserved (`0`) |
| 12 | 2 | requested FPS (normally `20`) |
| 14 | 4 | auth ticket |
| 22 | 4 | audio: `4096` off, `4097` on |
| 26 | 4 | quality: `0` SD, `1` HD |
| 30 | 3 | flags `01 01 01` in the tested app capture |
| 33 | 223 | zero padding |

The camera may send a **6-byte all-zero ack** before the response. Consume it if
present. Then read exactly 32 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `401` |
| 4 | 4 | result `1001` on success |
| 8 | 2 | negotiated FPS |
| 10 | 4 | width |
| 14 | 4 | height |
| 18 | 4 | max packet size |
| 22 | 1 | audio frequency code |
| 23 | 1 | audio bits |
| 24 | 1 | audio channels |
| 25 | 7 | reserved |

There is **no 12-byte "go" message** on the LAN path. Send cmd 303 immediately
after resp401. Waiting for a go message causes the camera to drop the session.

## 6. Stream start: cmd 303

Send a 256-byte buffer:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `303` |
| 4 | 4 | stream-start token `0x00003001` |
| 8 | 248 | zero padding |

The camera begins sending media. The first bytes are a frame header; do not
read an "ack" after cmd 303.

## 7. Video frames

Each fragment starts with a 12-byte header:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | magic `0x7f` |
| 1 | 1 | frame type: `0x00` I-frame, `0x01` P-frame |
| 2 | 1 | channel |
| 3 | 2 | total fragments |
| 5 | 2 | current fragment index (0-based) |
| 7 | 2 | payload length |
| 9 | 3 | reserved/flags |

Assemble fragments by `total`/`current` until `current == total - 1`. Validate:

- `total` in `1..4096`;
- `current < total`;
- payload length <= 64 KiB;
- assembled frame <= 8 MiB;
- fragment timeout <= 2 s.

Fragments of one frame arrive in TCP order; `current` must equal the next
expected index. A missing, duplicate, or out-of-order fragment means a damaged
frame: drop the partial frame and resynchronize on the next `0x7f` header. The
type byte is a hint (`0x00` I-frame, `0x01` P-frame); fragment types other than
these are not decoded in v1 (audio, section 8) and must never block video.

The assembled frame starts with a **16-byte media header**. Skip it before
decryption. The remaining bytes are decrypted with AES-128-ECB over 64 bytes of
each 80-byte block: decrypt the first 64 bytes, leave the following 16 bytes
untouched, advance by 80. Only complete 80-byte groups are encrypted; a
trailing partial group is left in the clear and must not be decrypted.

Media key derivation:

```
key[0..4]   = auth_ticket (LE32)
key[4..12]  = 0x618123462c14795c (LE64)
key[12..16] = 0x82800df0 (LE32)
```

The decrypted payload is H.264 Annex-B. Accept three- and four-byte start
codes, require at least one non-empty NAL unit, and reject a NAL unit whose
forbidden bit is set or whose type is 0. Detect SPS (type 7), PPS (type 8),
IDR (type 5), and non-IDR (type 1) slices. Do not transcode. Cache the last
SPS/PPS and keyframe metadata for late RTSP clients. H.265 is not supported:
its VPS/SPS/PPS NAL headers are detected before H.264 validation, logged as
an unsupported codec once per session, and never published; the rest of that
session's frames are dropped as well.

The 64/80-byte pattern must start at the beginning of the payload after the
16-byte media header. Decrypting the media header as payload, or starting at
the wrong offset, produces undecodable H.264.

## 8. Audio

Audio frames use a separate type/header in the media stream and carry G.711
A-law (PCMA), 8 kHz mono on the tested firmware. The service extracts the audio
payload and repacketizes it as 20 ms RTP packets (160 bytes). Audio is optional;
video must work with audio disabled.

Audio frame header variants are less well characterized than video. The
implementation must treat audio as best-effort in v1: validate lengths, drop
malformed frames, and never let audio failure break video.

## 9. PTZ command frames

PTZ commands are 16-byte frames sent on the live media TCP stream:

| Command | Bytes |
|---|---|
| right | `aa 00 00 00 e8 03 e8 03 ea 03 e8 03 00 00 01 00` |
| left | `aa 00 00 00 e8 03 e8 03 e9 03 e8 03 00 00 01 00` |
| up | `aa 00 00 00 e8 03 e8 03 e8 03 eb 03 00 00 01 00` |
| down | `aa 00 00 00 e8 03 e8 03 e8 03 ec 03 00 00 01 00` |
| stop | `aa 00 00 00 e8 03 e8 03 e8 03 e8 03 00 00 01 00` |

Send a direction command, wait for the movement interval, then send stop. Do not
assume all cameras have motors; capability byte 67 and the PTZ type byte decide
whether ONVIF PTZ is advertised. Zoom is not specified in this document.

## 10. Observed resolutions

| Quality | Width x height | FPS | Video | Audio |
|---|---:|---:|---|---|
| SD (`301` quality 0) | 640 x 360 | 20 | H.264 | PCMA 8 kHz mono |
| HD (`301` quality 1) | 1280 x 720 | 20 | H.264 | PCMA 8 kHz mono |

The camera reports its channel count in resp1168 byte 63. The tested v31 device
reports one channel. Some multi-lens models may use a different command or
cloud-only path; this document covers the single-channel LAN bulk stream.

## 11. Timeouts and limits

Suggested values; tune with captures and tests:

| Operation | Timeout |
|---|---:|
| TCP connect | 5 s |
| Auth request/response | 5 s |
| Prelogin | 5 s |
| Media login | 5 s |
| Fragment assembly | 2 s |
| Idle stream (no data) | 10 s |
| Connect/backoff cap | 30 s |
| RTSP session | 60 s |

Backoff: 1 s, 2 s, 4 s, ... cap 30 s, +/- 20% jitter. Authentication rejections
use a longer backoff and actionable logs; network failures reconnect normally.

## 12. Security notes

- The protocol has no transport encryption. Use a trusted LAN or VPN.
- Password material is encrypted with a legacy AES envelope, not a modern
  authenticated construction. Do not expose camera TCP 8800 to untrusted
  networks.
- Do not log passwords, random keys, tickets, or full packet payloads.
- Zeroize secrets after use.
- The camera is fragile: no port scans, no probe bursts, and no aggressive
  reconnect loops. Use bounded backoff.

## 13. Provenance

These notes are a protocol specification derived from wire observations. They
are not a port of any existing implementation. Tests must use synthetic data
and documentation IP ranges; no real device identifiers or captures belong in
this repository.
