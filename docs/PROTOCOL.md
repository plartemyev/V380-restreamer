# V380 LAN Wire Protocol (Normative Notes)

This document is the clean-room specification used by V380 Restreamer. It is
derived from packet captures and observed device behavior. It contains no
device IDs, IP addresses, passwords, hostnames, or capture files.

All multi-byte integers are little-endian unless stated otherwise. Offsets are
decimal. Fields not listed are zero/reserved in the tested firmware.

Revision 2026-12-11: reviewed against the v31 LAN captures. This revision adds
the missing audio specification (type `0x1a`, PCMA, contiguous AES-128-ECB,
60 ms frames), documents the 16-byte media header and shared millisecond
timestamp, corrects the auth-response domain offset, corrects the cmd 301
reserved field, records that the cmd 301 audio selector does not gate audio
(`0`, `0x1000`, and `0x1001` all streamed audio on 2026-12-11), and (as it
turned out, incorrectly) reversed the PTZ left/right byte values. It also
documents the app-to-camera speak packet shape and the 16-byte light,
starlight/IR, and image-orientation commands captured from the same app session.

Revision 2026-12-14: corrects section 9 from a direct capture of the official
app's live-view PTZ pad. Pan left is `1001` and right is `1002` (the 2026-12-11
reversal was wrong), tilt up is `1003` and down is `1004`, neutral is `1000`,
and the step byte is `0` for the pad's continuous move. The revision also
documents the app's repeat/stop behaviour and the control-channel heartbeat.
A second pass the same day makes the 377/477 connection persistent (section 4),
documents the full 16-byte `0xbc` heartbeat and its lifecycle, and corrects the
`0x2101` frame in section 6: it is a sound/audio-enable command (`0x1000` off,
`0x1001` on) on the media connection, not a channel selector on the control
connection.

Terminology:

- **decoder** - this service.
- **camera** - the V380 LAN endpoint on TCP 8800.
- **auth ticket** - opaque 32-bit value returned by command 1168.
- **session** - opaque 32-bit value returned by command 1168.

## 1. Transport

- TCP, IPv4, port 8800 (default; configurable per camera).
- Three independent TCP connections are used per media stream: authentication
  (short-lived), prelogin/control (kept open for the live session), and media.
  The control connection carries a 16-byte `0xbc` heartbeat every ~3 s; the
  media connection carries media and the 16-byte audio/PTZ commands (sections
  4, 6, and 9).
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
| 26 | 1 | reserved (`0`) |
| 27 | 32 | domain string (for example `<id>.nvdvr.net`; not needed for LAN) |
| 59 | 4 | device ID |
| 63 | 1 | channel count |
| 64 | 1 | audio capability |
| 65 | 1 | video capability |
| 66 | 1 | speak capability |
| 67 | 1 | PTZ capability |
| 68 | 1 | reverse capability |
| 69 | 1 | PTZ-X capability |
| 70 | 1 | PTZ-X count |
| 71 | 32 | capability/settings block |

The field positions above were re-checked against v31 LAN captures. In those
captures `deviceType=1`, `camType=0`, `vendorId=1`, `domainExists=1`, and the
domain string starts at offset 27, not 26. Offset 58 finishes the 32-byte domain
field; it is not a separate record-device ID. Earlier notes that placed the
domain at +26 or a record ID at +58 are off by one for this firmware.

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

Close the auth connection after reading the 256-byte response; the prelogin and
media logins use new TCP connections. The auth ticket is required by the media
login. Treat it as opaque; do not assume it is stable across connections or
sessions.

## 4. Prelogin / control: cmd 377 / 477 (persistent connection)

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

**Do not close this connection after the 477 response.** Keep it open for the
lifetime of the media stream as the control/heartbeat channel:

- Send the 16-byte heartbeat `bc 00 00 00 00 00 00 00 00 00 00 00 00 00 00
  00` (every byte except the leading `bc` is zero). The app's first heartbeat
  follows the 477 response by about 2.4-2.8 s, then repeats every ~3.0 s
  (measured 2.96-3.05 s in a 132-beat capture). No field was observed to vary
  across more than 700 collected beats in five capture files.
- The camera sends no payload on this socket after 477; the captures contain
  only TCP ACKs. Drain and ignore any inbound bytes.
- Close it when the stream ends. Treat EOF or a socket error on it as a lost
  control channel: tear down and reconnect the stream and its media connection.
- Do not send the media login on this connection. The camera can answer cmd 301
  without the prelogin but may never start frames; perform the prelogin first
  and open a new TCP connection for the media login.
- One control connection per media stream is supported: the app opens one
  377/477 connection for each stream it starts, and two parallel streams with
  independent prelogin connections worked in testing. A single shared control
  connection per camera is not required and was not captured.

Only the auth connection (section 3) is closed after its response.

## 5. Media login: cmd 301 / 401

Open another new TCP connection. Send 256 bytes:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `301` |
| 4 | 4 | device ID |
| 8 | 4 | reserved (`0`) |
| 12 | 2 | requested FPS (normally `20`) |
| 14 | 4 | auth ticket |
| 18 | 4 | reserved (`0`) |
| 22 | 4 | audio-related selector: `0x1000` (`4096`) matches the app; does **not** gate audio on the tested firmware |
| 26 | 4 | quality: `0` SD, `1` HD |
| 30 | 3 | flags `01 01 01` in the tested app capture |
| 33 | 223 | zero padding |

The 4 bytes at offset 18 are reserved and were zero in the tested firmware; do
not omit them when building the 256-byte request.

The field at offset 22 is audio-related but **does not gate audio** on the
tested v31 LAN firmware. Three 10-second sessions were run on 2026-12-11 with
the same camera and credentials:

| cmd301 offset 22 | Audio frames in 10 s |
|---:|---:|
| `0` | 165 |
| `0x1000` (4096) | 165 |
| `0x1001` (4097) | 165 |

All three produced identical type-`0x1a`, 496-byte audio frames. The earlier
notes that labeled `4096` as "audio off" were wrong, and `0` does not turn audio
off either. Send `0x1000` to match the official app, but assume the camera will
stream audio regardless. To produce a video-only stream, **drop type-`0x1a`
frames in the service and omit the audio track from SDP/ONVIF**; do not rely on
this field. What the field actually controls (if anything) remains unknown.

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
| 22 | 1 | audio frequency code (`0` observed with 8 kHz A-law) |
| 23 | 1 | audio bits (`16` observed; not the 8-bit A-law payload width) |
| 24 | 1 | audio channels (`1`) |
| 25 | 7 | reserved |

The 32-byte response is a header plus a 16-byte zero tail. A 6-byte zero ack may
precede it; consume that first. The response reports the requested FPS (20), not
the long-term measured frame rate: captures of the same session show roughly 16.7
video frames per second, so use media timestamps rather than the FPS field for
pacing.

There is **no 12-byte "go" message** on the LAN path. Send cmd 303 immediately
after resp401. Waiting for a go message causes the camera to drop the session.

## 6. Stream start: cmd 303

Send a 256-byte buffer:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command `303` |
| 4 | 4 | stream-start token `0x00003001` |
| 8 | 248 | zero padding |

The camera may begin sending media as soon as it has answered cmd 301, even
before cmd 303 is transmitted; do not require a response boundary. Send cmd 303
immediately after resp401 and then parse whatever follows. Do not wait for or
read an "ack" after cmd 303; the first media bytes are a 12-byte frame header
(magic `0x7f`), possibly preceded by a short control packet that the resync
logic must skip.

Two optional details from the official app's LAN capture:

- The app also sends a 16-byte **sound/audio-enable** command on the media
  connection after cmd 303 (about 0.2-0.4 s later):
  `01 21 00 00 <channel:u32 LE> <audio:u16 LE> 00 00 00 00 00 00`
  with channel `0` and audio `0x1000` (off/paused) or `0x1001` (on):
  `01 21 00 00 00 00 00 00 00 10 00 00 00 00 00 00` (off) and
  `01 21 00 00 00 00 00 00 01 10 00 00 00 00 00 00` (on). The native app names
  this command Sound/audioEnable; it is not a channel selector. The camera
  streams without it and audio frames are sent regardless (section 8), so it
  is optional; v380-restreamer sends it 300 ms after cmd 303 for parity, with
  `0x1001` when the stream's audio is on and `0x1000` when it is off.
- There is no cmd 5005 acknowledgement traffic on the LAN path (that is a cloud
  bulk-channel detail). Do not send it.

## 7. Media frames

### 7.1 Outer fragment header

Every fragment starts with a 12-byte outer header:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | magic `0x7f` |
| 1 | 1 | frame type: `0x00` I-frame, `0x01` P-frame, `0x1a` audio |
| 2 | 1 | sequence: the low byte of the media-header frame ID (§7.2); in the app capture that read as `1` for a video and `2` for an audio frame. Not a channel; every fragment of a frame repeats it |
| 3 | 2 | total fragments |
| 5 | 2 | current fragment index (0-based) |
| 7 | 2 | payload length |
| 9 | 3 | reserved/flags (zero) |

Known outer frame types:

| Type | Meaning | v1 behavior |
|---:|---|---|
| `0x00` | video I-frame | assemble, decrypt, H.264 |
| `0x01` | video P-frame | assemble, decrypt, H.264 |
| `0x1a` | audio (G.711 A-law on the tested v31 firmware) | see §8 |
| `0x5b` | non-media/control (seen by the working client) | consume payload and discard |
| `0x16` | legacy audio (reported ADPCM on older firmware) | log unsupported, keep video |
| `0x18`, `0x28`, `0x29`, `0x5c` | H.265/other video on some firmware | detect and log unsupported |

Any other type must have its payload consumed and discarded; never feed it to
the video decoder.

Assemble fragments by `total`/`current` until `current == total - 1`. A fragment
with `current == 0` starts a new frame and aborts any partial frame. Audio frames
are single-fragment (`total == 1`). Validate:

- `total` in `1..4096`;
- `current < total`;
- payload length <= 64 KiB (the 16-bit field caps it at 65535);
- assembled frame <= 8 MiB;
- fragment timeout <= 2 s.

Fragments of one frame arrive in TCP order; `current` must equal the next
expected index. A missing, duplicate, or out-of-order fragment means a damaged
frame: drop the partial frame and resynchronise on the next `0x7f` header. The
type byte selects the decoder (video, audio, or discard); unknown types are
consumed and discarded and must never block video.

The tested camera reports `max packet size = 512` in resp401 and sends video
fragments of 500 payload bytes. Do not hard-code 500; use the length field.

If the first byte is not `0x7f`, resynchronise by scanning forward **one byte at
a time**, not by whole 12-byte steps. Some firmware emits `0x1f` or `0x6f`
control bytes; those, and any unparsable header, must be skipped without
desynchronising the stream.

### 7.2 Media header

The assembled frame begins with a **16-byte plaintext media header**, followed
by the codec payload. The header is present once per frame, at the start of
fragment 0; continuation fragments are raw payload.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | frame ID; one global counter shared by audio and video |
| 4 | 2 | media type: `0x0000` I-frame, `0x0001` P-frame, `0x001a` audio |
| 6 | 2 | rate hint: 8..20 on the tested unit, most often 14 or 15 for both tracks; do not depend on it |
| 8 | 8 | timestamp, little-endian, **Unix epoch milliseconds** |

The inner media type mirrors the outer frame type. The frame ID increments by
one for each media frame across both tracks (a video frame and the following
audio frame have consecutive IDs). Audio and video use the **same 64-bit
millisecond clock**; in the capture the first video frame was at
`...912835` and the next audio frame at `...912860`, 25 ms later. This shared
clock is what makes A/V sync possible: carry each frame's camera timestamp
into its RTP timestamp (§8.3). On the tested unit the clock advances in 5 ms
steps. Video frames are stamped 65-70 ms apart (15 fps by night; the resp401
FPS field says 20) and never regress. Audio frames are stamped 60 ms apart in
74% of cases and in 30/90 and 0/120 pairs otherwise, so an audio stamp may
tie or sit half a frame from its neighbours although the audio itself is
contiguous.

### 7.3 Media encryption

Encryption applies only when the auth-response version byte (resp1168 offset 12)
is **greater than 30**. Version 30 and older are legacy plaintext.

Media key derivation:

```
key[0..4]   = auth_ticket (LE32)
key[4..12]  = 0x618123462c14795c (LE64)
key[12..16] = 0x82800df0 (LE32)
```

Video payload (after the 16-byte media header) uses a **64/80-byte stride**:
process the payload in 80-byte steps starting at offset `0`. Whenever at least
64 bytes remain (`off + 64 <= len`), AES-128-ECB decrypt the 64 bytes as four
16-byte blocks, leave any following 16 bytes untouched, and advance by 80. A
trailing partial group of fewer than 64 bytes is left in the clear; a trailing
group of 64..79 bytes has its first 64 bytes encrypted and the remaining
`0..15` bytes in the clear. Captured video frames are not always a multiple of
80 bytes.

Audio payload uses **contiguous AES-128-ECB**, not the 64/80 stride. See §8.

There is no IV and no authentication. Do not decrypt the 16-byte media header.
The 64/80 pattern must start at the beginning of the payload after that header;
decrypting the header as payload, or starting at the wrong offset, produces
undecodable H.264.

### 7.4 H.264

The decrypted video payload is H.264 Annex-B. Accept three- and four-byte start
codes, require at least one non-empty NAL unit, and reject a NAL unit whose
forbidden bit is set or whose type is 0. Detect SPS (type 7), PPS (type 8), IDR
(type 5), and non-IDR (type 1) slices. Do not transcode. Cache the last SPS/PPS
and keyframe metadata for late RTSP clients.

H.265 is not supported: its VPS/SPS/PPS NAL headers are detected before H.264
validation, logged as an unsupported codec once per session, and never
published; the rest of that session's video frames are dropped as well.

## 8. Audio

The tested v31 LAN firmware sends **G.711 A-law (PCMA), 8 kHz, mono, 8-bit** in
60 ms frames (480 payload bytes). This was confirmed by decrypting audio frames
from the official-app LAN capture: the payload decodes to A-law silence
(`0x55`/`0xd5`, PCM -8/+8) on a quiet microphone. The resp401 "audio bits = 16"
field does not describe the A-law payload width; do not use it to infer the
payload format.

Audio is also always present on the tested v31 LAN firmware: cmd 301 offset 22
values `0`, `0x1000`, and `0x1001` all produced the same type-`0x1a` stream. See
§5. Video-only operation must therefore be implemented by discarding audio
frames locally, not by asking the camera to stop them.

### 8.1 Frame shape

Audio uses outer type `0x1a`, `total = 1`, `current = 0`. The captured
payload length is 496 bytes: a 16-byte media header plus 480 bytes of
encrypted A-law. (The `02` in the outer header below is the frame ID's low
byte, §7.1.)

```
outer header:  7f 1a 02 01 00 00 00 f0 01 00 00 00
media header:  02 00 00 00 1a 00 10 00 <timestamp:u64 LE, ms>
payload:       480 bytes, AES-128-ECB ciphertext
```

The media header is the same 16-byte header described in §7.2. It is plaintext;
only the bytes after it are encrypted. The `0x0010` at media-header offset 6 is a
rate hint, not a fixed length; captured values range from 13 to 18.

Audio and video frames alternate in the same TCP stream. A video frame and the
following audio frame share consecutive frame IDs and have timestamps only a few
milliseconds apart.

### 8.2 Decryption

Decrypt the bytes after the 16-byte media header with **contiguous**
AES-128-ECB using the same media key as video (§7.3). Do not use the 64/80-byte
video stride. Decrypt `floor(length / 16) * 16` bytes; the tested frames are 480
bytes (30 blocks). Drop any trailing partial block.

A-law silence is expected on a quiet microphone: the decrypted bytes alternate
around `0x55` and `0xd5`. Do not treat that as a decode failure.

### 8.3 RTP output

- Payload type **8**, clock rate **8000**, channels **1**.
- Repacketise the 480-byte camera frame into three **160-byte (20 ms)** RTP
  packets. Do not send a single 60 ms packet.
- RTP timestamp: the frame's camera timestamp (§7.2) carried onto the
  service's clock, 160 per packet. Video does the same with its own stamps, so
  both tracks share one timeline and A/V sync is the camera's. The stamps are
  not sample-accurate (the 30/90 and 0/120 pairs): start each frame where the
  previous one ended unless its stamp is more than half a frame later, which
  means frames are missing.
- Marker bit is 0 for audio. Sequence number and SSRC are per client and
  independent of the video track.
- Audio does not wait for a keyframe. On PLAY, start at the next audio frame;
  drop at most one pre-PLAY frame rather than building an unbounded queue.
- Audio is best-effort in v1: malformed lengths, bad decryption, or a codec
  variant must drop the audio frame and never break video.

### 8.4 Legacy and variant audio

Some firmware variants are reported to send type `0x16` with a 20-byte header
and ADPCM instead of type `0x1a`/A-law. v1 targets `0x1a`; log `0x16` as an
unsupported audio variant, continue video, and leave an explicit configuration
hook for a later codec. Do not guess the codec from the resp401 fields alone.

### 8.5 Uplink speak audio (app to camera)

The official app's **Speak** button sends audio in the opposite direction on the
same media TCP connection. The captured packet shape is:

```
b4 00 00 00 | 01 00 | 16 00 | 00 00 00 00 00 00 | <seq:u16 LE> | <256-byte payload>
```

- Command word `0x000000b4` (180).
- `0x0001` and `0x0016` (22) follow; their exact meaning is unresolved.
- The 16-bit sequence starts at `0x0101` and increments per packet.
- The 256-byte payload is encrypted with the same media key as the downlink
  stream. The app feeds 256-byte PCM buffers at the camera's audio rate
  (8 kHz observed) and sends roughly every 16 ms while Speak is held.

The plaintext codec inside the encrypted uplink payload was **not** resolved in
this capture; it may be ADPCM or another encoded form. v1 does not implement
intercom/speaker output. Treat this as captured protocol territory for a later
milestone, not as a decoding recipe.

## 9. PTZ command frames

PTZ commands are plaintext 16-byte frames sent on the live media TCP connection
(the same connection that carries cmd 301/303 and the media frames). They are
not part of the encrypted media payload. The frame has two independent 16-bit
axis words:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | command word, `aa 00 00 00` |
| 4 | 2 | constant `1000` |
| 6 | 2 | constant `1000` |
| 8 | 2 | pan axis: `1000` neutral, `1001` left, `1002` right |
| 10 | 2 | tilt axis: `1000` neutral, `1003` up, `1004` down |
| 12 | 2 | zero |
| 14 | 1 | step: `0` continuous (press-and-hold), `1` swipe step |
| 15 | 1 | zero |

All fields are little-endian. The complete frames captured from the official
app on 2026-12-14 are:

| Action | Bytes |
|---|---|
| pan left | `aa 00 00 00 e8 03 e8 03 e9 03 e8 03 00 00 00 00` |
| pan right | `aa 00 00 00 e8 03 e8 03 ea 03 e8 03 00 00 00 00` |
| tilt up | `aa 00 00 00 e8 03 e8 03 e8 03 eb 03 00 00 00 00` |
| tilt down | `aa 00 00 00 e8 03 e8 03 e8 03 ec 03 00 00 00 00` |
| neutral | `aa 00 00 00 e8 03 e8 03 e8 03 e8 03 00 00 00 00` |

Left is `1001` and right is `1002`; earlier notes had these two reversed.
Evidence: the app's live-view PTZ pad produced `1002` for its right arrow and
`1001` for its left arrow, and the view moved right/returned accordingly.

The app also keeps the 377/477 prelogin TCP connection open for the whole live
session and sends the 16-byte `bc` heartbeat on it every ~3 s (section 4). The
PTZ frames themselves go on the media connection. A client that closes the
prelogin socket can still receive video, but the camera may ignore PTZ; this is
the leading explanation for PTZ frames that reach the camera without moving it
(not yet proven).

Movement behaviour:

- While a direction button is held, the app repeats the direction frame about
  every 100 ms, then stops sending when the button is released. It sends **no
  neutral frame** on release; the camera stops itself after the last direction
  frame.
- A neutral frame stops movement immediately and is the safe choice for
  `Stop` and for movement timeouts.
- Movement is driven by the repeated frames. A single frame must not be assumed
  to produce continuous motion, so ONVIF `ContinuousMove` is translated into
  repeated direction frames while movement is active. The app repeats at about
  10 Hz; a steady 5-10 Hz tick is the intended range.
- The two axis words were captured only one axis at a time. Diagonal movement
  (both words non-neutral in one frame) is permitted by the layout but was not
  captured; verify it on hardware before advertising diagonal motion.
- The trailer's byte 14 is the step selector: `00` for the live-view pad's
  continuous move, `01` for the app's swipe/fling step. All frames in the
  2026-12-14 pad capture carried `00`; the `01` variant used by earlier
  reference frames was not captured but exists in the app's native code.
  ONVIF `ContinuousMove` should use step `00`.

Do not assume all cameras have motors; capability byte 67 and the PTZ type byte
decide whether ONVIF PTZ is advertised. Zoom is not specified in this document.

### 9.1 Light, starlight/IR, and image orientation

These are also 16-byte commands on the live media TCP stream. Captured from the
official app on 2026-12-11 while its live view was active:

| Function | Mode | Bytes |
|---|---|---|
| White light ON | 1001 | `c4 00 00 00 e9 03 00 00 00 01 00 00 00 00 00 00` |
| White light OFF | 1002 | `c4 00 00 00 ea 03 00 00 00 01 00 00 00 00 00 00` |
| White light AUTO | 1003 | `c4 00 00 00 eb 03 00 00 00 01 00 00 00 00 00 00` |
| Starlight / IR ON | 1001 | `c5 00 00 00 e9 03 00 00 01 00 00 00 00 00 00 00` |
| Starlight / IR OFF | 1002 | `c5 00 00 00 ea 03 00 00 01 00 00 00 00 00 00 00` |
| Starlight / IR AUTO | 1003 | `c5 00 00 00 eb 03 00 00 01 00 00 00 00 00 00 00` |
| Orientation 1000 | 1000 | `be 00 00 00 e8 03 00 00 00 00 00 00 00 00 00 00` |
| Orientation 1001 | 1001 | `be 00 00 00 e9 03 00 00 00 00 00 00 00 00 00 00` |

The mode word is a little-endian `u32`: `1001` ON, `1002` OFF, `1003` AUTO. The
`0xbe` pair is the app's "Inversion" function (image orientation), not an IR-cut
control; the IR/night-vision control is the `0xc5` starlight command. The app
reaches these through `setLightParam`, `setStarLightParam`, and
`setCamImageOrientation` respectively.

These controls are not exposed by v1's ONVIF/HTTP surface. They are documented
so a later milestone can add them without another reverse-engineering pass; do
not send them unless the user explicitly configures the feature, because the
white light and IR mode are physically visible.

## 10. Observed resolutions

| Quality | Width x height | FPS | Video | Audio |
|---|---:|---:|---|---|
| SD (`301` quality 0) | 640 x 360 | 20 requested, ~16.7 measured | H.264 | PCMA 8 kHz mono, 60 ms frames |
| HD (`301` quality 1) | 1280 x 720 | 20 requested, ~16.7 measured | H.264 | PCMA 8 kHz mono, 60 ms frames |

The camera reports its channel count in resp1168 byte 63. The tested v31 device
reports one channel. Some multi-lens models may use a different command or
cloud-only path; this document covers the single-channel LAN bulk stream.

The resp401 audio fields are not a reliable codec description: the tested device
reports frequency code 0 and 16 audio bits while actually sending 8-bit G.711
A-law at 8 kHz in 60 ms frames. Determine the audio format from the frame type
(`0x1a`) and the payload, not from these fields.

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
| RTSP accept to PLAY | 10 s |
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
