#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: full login handshake and frame pipeline against the mock
# camera (PLAN.md sections 17 and 19, M2/M3 acceptance). Scenarios:
# per-quality success with negotiated parameters and decrypted H.264 ready,
# the optional 6-byte ack, parallel SD+HD on one camera, two cameras in
# parallel, a prelogin failure result, a missing prelogin response, a media
# failure result, the media-login timeout, invalid fragment headers with
# resynchronization, H.265 detection (never exposed as H.264), the cmd 303
# token check, recovery when the camera starts serving a valid handshake
# after failures, the heartbeat on the kept-open 377/477 connection with the
# sound/audio-enable command, and the reconnect when the camera closes that
# control connection. Every scenario
# asserts that no secret material appears in the logs.
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/handshake-work
pwtext='s3cr3t-PW!'
export MOCK_PASSWORD="$pwtext" # the mock decrypts the cmd 1167 envelope
svc_pid=0
mock_pid=0

cleanup() {
    if [ "$svc_pid" -ne 0 ]; then
        kill "$svc_pid" >/dev/null 2>&1 || true
    fi
    if [ "$mock_pid" -ne 0 ]; then
        kill "$mock_pid" >/dev/null 2>&1 || true
    fi
    rm -rf "$base"
}
trap cleanup EXIT INT TERM

rm -rf "$base"
mkdir -p "$base"
pw=$base/front.password
printf '%s\n' "$pwtext" > "$pw"
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

start_mock() { # $1=port (0 = ephemeral)  $2=mode
    "$mock" "$1" 1001 "${2:-normal}" > "$base/mock.out" 2>&1 &
    mock_pid=$!
    i=0
    while [ $i -lt 150 ]; do
        if grep -q '^ready ' "$base/mock.out" 2>/dev/null; then
            break
        fi
        i=$((i + 1))
        sleep 0.1
    done
    grep -q '^ready ' "$base/mock.out" || fail "mock did not become ready"
    mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$base/mock.out")
    [ -n "$mock_port" ] || fail "mock port not reported"
}

server_section() { # listeners on loopback, on ports nothing else holds
    rp=$("$probe" --free-port)
    hp=$("$probe" --free-port)
    while [ "$hp" = "$rp" ]; do hp=$("$probe" --free-port); done
    printf '[server]\nbind = 127.0.0.1\nrtsp_port = %s\nhttp_port = %s\nstream_mode = always\n' \
        "$rp" "$hp"
}

write_conf() { # $1=port, $2=streams list
    server_section > "$base/v380.conf"
    printf '[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = %s\npassword_file = %s\n' \
        "$1" "$2" "$pw" >> "$base/v380.conf"
}

write_conf_two_cameras() { # $1=port
    server_section > "$base/v380.conf"
    printf '[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n[camera drive]\nid = 67890\nip = 127.0.0.1\nport = %s\nstreams = hd\npassword_file = %s\n' \
        "$1" "$pw" "$1" "$pw" >> "$base/v380.conf"
}

start_svc() {
    : > "$base/svc.log"
    "$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
    svc_pid=$!
    i=0
    while [ $i -lt 150 ]; do
        if grep -q 'event=listening' "$base/svc.log" 2>/dev/null; then
            return 0
        fi
        kill -0 "$svc_pid" 2>/dev/null || break
        i=$((i + 1))
        sleep 0.1
    done
    fail "service did not start listening: $(tail -n 3 "$base/svc.log")"
}

stop_svc() {
    kill -TERM "$svc_pid" 2>/dev/null || fail "service already exited"
    rc=0
    wait "$svc_pid" || rc=$?
    svc_pid=0
    [ "$rc" -eq 0 ] || fail "service did not exit cleanly (rc=$rc)"
}

stop_mock() {
    kill "$mock_pid" >/dev/null 2>&1 || true
    wait "$mock_pid" 2>/dev/null || true
    mock_pid=0
}

wait_log() { # $1=extended regex; bounded to ~15 s
    i=0
    while [ $i -lt 150 ]; do
        if grep -qE -- "$1" "$base/svc.log"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "timeout waiting for log pattern: $1"
}

wait_mock() { # $1=extended regex; bounded to ~15 s
    i=0
    while [ $i -lt 150 ]; do
        if grep -qE -- "$1" "$base/mock.out"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "timeout waiting for mock output: $1"
}

check_no_secrets() {
    if grep -qF -- "$pwtext" "$base/svc.log"; then
        fail "password text leaked into the log"
    fi
    if grep -qE 'ticket=|envelope=|session=' "$base/svc.log"; then
        fail "ticket, session, or envelope material logged"
    fi
    if grep -q 'event=assert_failed' "$base/svc.log"; then
        fail "service raised an assertion failure: $(grep 'event=assert_failed' "$base/svc.log" | head -n 1)"
    fi
}

check_mock_protocol() { # fails when the mock saw a protocol violation
    if grep -qE '^(bad303|badcmd|badauth|badticket|badselector|badquality|badctrl)' \
        "$base/mock.out"; then
        fail "mock observed a protocol violation: $(grep -E '^bad' "$base/mock.out" | head -n 1)"
    fi
}

check_no_frame_errors() {
    if grep -qE 'event=frame_dropped' "$base/svc.log"; then
        fail "service dropped a frame from a well-formed mock stream"
    fi
}

# --- scenario: SD success with negotiated parameters and H.264 ready --------

start_mock 0 normal
write_conf "$mock_port" sd
start_svc
wait_log 'event=stream_up camera=front stream=sd width=640 height=360 fps=20'
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
check_no_frame_errors
check_mock_protocol
grep -q '^media_done quality=0' "$base/mock.out" ||
    fail "mock did not validate the cmd 303 stream start"
wait_mock '^frames_done quality=0'
check_no_secrets
stop_svc
stop_mock

# --- scenario: HD success with the optional 6-byte ack -----------------------

start_mock 0 ack
write_conf "$mock_port" hd
start_svc
wait_log 'event=stream_up camera=front stream=hd width=1280 height=720 fps=20'
wait_log 'event=h264_ready camera=front stream=hd profile_level_id=0x42c00c'
check_no_frame_errors
check_mock_protocol
grep -q '^media_done quality=1' "$base/mock.out" ||
    fail "mock did not validate the cmd 303 stream start"
check_no_secrets
stop_svc
stop_mock

# --- scenario: early media and 0x5b control frame before cmd 303 -------------

start_mock 0 earlymedia
write_conf "$mock_port" sd
start_svc
wait_log 'event=stream_up camera=front stream=sd width=640 height=360 fps=20'
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
if grep -q 'media_extra_bytes' "$base/svc.log"; then
    fail "early media after resp401 triggered media_extra_bytes"
fi
check_no_frame_errors
check_mock_protocol
wait_mock '^frames_done quality=0'
check_no_secrets
stop_svc
stop_mock

# --- scenario: legacy v30 plaintext video and audio --------------------------

start_mock 0 v30
write_conf "$mock_port" sd
start_svc
wait_log 'event=auth_ok camera=front stream=sd version=30'
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
wait_log 'event=audio_ready camera=front stream=sd bytes=480 packets=3'
check_no_frame_errors
if grep -q 'event=audio_dropped' "$base/svc.log"; then
    fail "plaintext v30 audio triggered audio_dropped"
fi
check_mock_protocol
wait_mock '^frames_done quality=0'
check_no_secrets
stop_svc
stop_mock

# --- scenario: H.265 is detected and never exposed ---------------------------

start_mock 0 h265
write_conf "$mock_port" sd
start_svc
wait_log 'event=codec_unsupported camera=front stream=sd codec=h265'
if grep -q 'event=h264_ready' "$base/svc.log"; then
    fail "an H.265 stream was reported as H.264-ready"
fi
check_mock_protocol
wait_mock '^frames_done quality=0'
check_no_secrets
stop_svc
stop_mock

# --- scenario: parallel SD+HD on one camera ----------------------------------

start_mock 0 normal
write_conf "$mock_port" sd,hd
start_svc
wait_log 'event=stream_up camera=front stream=sd'
wait_log 'event=stream_up camera=front stream=hd'
check_mock_protocol
count=$(grep -c 'event=stream_up' "$base/svc.log" || true)
[ "$count" -ge 2 ] || fail "expected two stream_up lines (got $count)"
check_no_secrets
stop_svc
stop_mock

# --- scenario: two cameras authenticate and stream in parallel ---------------

start_mock 0 normal
write_conf_two_cameras "$mock_port"
start_svc
wait_log 'event=stream_up camera=front stream=sd'
wait_log 'event=stream_up camera=drive stream=hd'
check_mock_protocol
check_no_secrets
stop_svc
stop_mock

# --- scenario: prelogin failure result (camera-specific, bounded retry) ------

start_mock 0 badprelogin
write_conf "$mock_port" sd
start_svc
wait_log 'event=prelogin_error.*result=1002'
wait_log 'event=reconnect.*reason=prelogin_error'
# The failure counter survives a successful auth, so the second full attempt
# backs off further (2 s base, +/- 20%): a half-working camera is not retried
# in a tight loop.
i=0
while { [ "$(grep -c 'event=prelogin_error' "$base/svc.log")" -lt 2 ] ||
        [ "$(grep -c 'event=reconnect.*reason=prelogin_error' "$base/svc.log")" -lt 2 ]; } &&
      [ $i -lt 150 ]; do
    i=$((i + 1))
    sleep 0.1
done
delay=$(grep 'event=reconnect.*reason=prelogin_error' "$base/svc.log" |
        tail -n 1 | sed -n 's/.*delay_ms=\([0-9][0-9]*\).*/\1/p')
[ -n "$delay" ] && [ "$delay" -ge 1500 ] ||
    fail "post-auth backoff did not grow (delay_ms=${delay:-none})"
check_mock_protocol
check_no_secrets
stop_svc
stop_mock

# --- scenario: missing prelogin response (EOF) -------------------------------

start_mock 0 noprelogin
write_conf "$mock_port" sd
start_svc
wait_log 'event=reconnect.*reason=prelogin_eof'
check_no_secrets
stop_svc
stop_mock

# --- scenario: media login failure result ------------------------------------

start_mock 0 badmedia
write_conf "$mock_port" sd
start_svc
wait_log 'event=media_error.*result=1002'
wait_log 'event=reconnect.*reason=media_error'
check_mock_protocol
check_no_secrets
stop_svc
stop_mock

# --- scenario: media login timeout (mock answers too late) -------------------

start_mock 0 mediadelay:8000
write_conf "$mock_port" sd
start_svc
wait_log 'event=reconnect.*reason=media_timeout'
check_no_secrets
stop_svc
stop_mock

# --- scenario: invalid fragment header, then resynchronization --------------

start_mock 0 badframe
write_conf "$mock_port" sd
start_svc
wait_log 'event=frame_dropped camera=front stream=sd reason=fragment'
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
check_mock_protocol
check_no_secrets
stop_svc
stop_mock

# --- scenario: recovery when the camera starts serving ------------------------

# The failing and the working mock must use the same port so they look
# identical to the already-running service: take the ephemeral port the
# first mock bound and hand the same port to the restart instead of
# hard-coding a port another process may own.
start_mock 0 noprelogin
recovery_port=$mock_port
write_conf "$recovery_port" sd
start_svc
wait_log 'event=reconnect.*reason=prelogin_eof'
stop_mock
start_mock "$recovery_port" normal
wait_log 'event=stream_up camera=front stream=sd width=640'
check_mock_protocol
check_no_secrets
stop_svc
stop_mock

# --- scenario: heartbeat on the kept-open 377/477 connection -----------------

start_mock 0 stream
write_conf "$mock_port" sd
start_svc
wait_log 'event=stream_up camera=front stream=sd'
# The first 0xbc heartbeat follows the 477 response by ~2.5 s and the next
# ones every ~3 s: two beats prove the periodic timer, not only the first.
# The app's sound/audio-enable command follows cmd 303 on the media
# connection (docs/PROTOCOL.md section 6); audio = on sends the "on" form.
wait_mock '^audio_cmd on$'
i=0
while [ "$(grep -c '^ctrl_hb$' "$base/mock.out")" -lt 2 ] && [ $i -lt 150 ]; do
    i=$((i + 1))
    sleep 0.1
done
[ "$(grep -c '^ctrl_hb$' "$base/mock.out")" -ge 2 ] ||
    fail "control connection carried no periodic heartbeat"
check_mock_protocol
check_no_secrets
stop_svc
stop_mock

# --- scenario: the camera closes the control connection ----------------------

start_mock 0 ctrlclose
write_conf "$mock_port" sd
start_svc
# A lost control channel takes the whole session down: the stream reconnects
# through the bounded backoff like after any other lost connection.
wait_log 'event=reconnect.*reason=ctrl_eof'
i=0
while [ "$(grep -c 'event=reconnect.*reason=ctrl_eof' "$base/svc.log")" -lt 2 ] &&
      [ $i -lt 150 ]; do
    i=$((i + 1))
    sleep 0.1
done
[ "$(grep -c 'event=reconnect.*reason=ctrl_eof' "$base/svc.log")" -ge 2 ] ||
    fail "stream did not retry after losing the control connection"
check_no_secrets
stop_svc
stop_mock

echo "handshake integration tests passed"
