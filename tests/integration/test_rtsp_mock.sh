#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: RTSP against the mock camera (PLAN.md sections 17 and
# 19, M4/M5 acceptance). Scenarios: a TCP-interleaved client plays H.264 +
# PCMA audio, a video-only client receives only video on an audio-enabled
# stream, a second client joins and leaves early without disturbing the
# first, a UDP client keeps its two-track session alive with receiver
# reports and receives both sender reports, an unknown stream is refused,
# the service shuts down cleanly while a client is attached, audio = off
# produces a valid video-only stream while the mock still sends audio,
# silence passes through, malformed and legacy type-0x16 audio drop without
# affecting video, and mid-stream audio stop leaves video running. Every
# scenario asserts that no secret material appears in the logs.
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/rtsp-work
pwtext='s3cr3t-PW!'
export MOCK_PASSWORD="$pwtext" # the mock decrypts the cmd 1167 envelope
svc_pid=0
mock_pid=0
rtsp_port=0

cleanup() {
    if [ "$svc_pid" -ne 0 ]; then
        kill "$svc_pid" >/dev/null 2>&1 || true
        wait "$svc_pid" 2>/dev/null || true
    fi
    if [ "$mock_pid" -ne 0 ]; then
        kill "$mock_pid" >/dev/null 2>&1 || true
        wait "$mock_pid" 2>/dev/null || true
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

start_mock() { # $1=port (0 = ephemeral), $2=mode, [$3=audio mode]
    if [ -n "${3:-}" ]; then
        "$mock" "$1" 1001 "$2" "$3" > "$base/mock.out" 2>&1 &
    else
        "$mock" "$1" 1001 "$2" > "$base/mock.out" 2>&1 &
    fi
    mock_pid=$!
    i=0
    while [ $i -lt 150 ]; do
        if grep -q '^ready ' "$base/mock.out" 2>/dev/null; then
            mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$base/mock.out")
            [ -n "$mock_port" ] || fail "mock port not reported"
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "mock did not become ready"
}

stop_mock() {
    kill "$mock_pid" >/dev/null 2>&1 || true
    wait "$mock_pid" 2>/dev/null || true
    mock_pid=0
}

stop_svc() {
    kill -TERM "$svc_pid"
    i=0
    while kill -0 "$svc_pid" 2>/dev/null && [ $i -lt 60 ]; do
        i=$((i + 1))
        sleep 0.1
    done
    kill -0 "$svc_pid" 2>/dev/null && fail "service did not stop within 6 s"
    rc=0
    wait "$svc_pid" || rc=$?
    svc_pid=0
    [ "$rc" -eq 0 ] || fail "service did not exit cleanly (rc=$rc)"
}

write_conf() { # $1=camera port, [$2=audio on|off]
    rtsp_port=$("$probe" --free-port)
    http_port=$("$probe" --free-port)
    while [ "$http_port" = "$rtsp_port" ]; do http_port=$("$probe" --free-port); done
    printf '[server]\nbind = 127.0.0.1\nrtsp_port = %s\nhttp_port = %s\nstream_mode = always\n[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n' \
        "$rtsp_port" "$http_port" "$1" "$pw" > "$base/v380.conf"
    if [ -n "${2:-}" ]; then
        printf 'audio = %s\n' "$2" >> "$base/v380.conf"
    fi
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
}

check_no_client_errors() {
    if grep -qE 'event=(bad_request|client_slow|queue_full|assert_failed)' "$base/svc.log"; then
        fail "a client hit a server-side error: $(grep -E 'event=(bad_request|client_slow|queue_full|assert_failed)' "$base/svc.log" | head -n 1)"
    fi
}

probe_url() { # $1=camera/quality, then the probe arguments
    url=$1
    shift
    "$probe" "rtsp://127.0.0.1:$rtsp_port/cam/$url" "$@"
}

# --- scenarios against one running service ---------------------------------
# The mock streams for 50 s; every scenario below attaches to that stream.

start_mock 0 stream:1000
write_conf "$mock_port"
start_svc
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
wait_log 'event=audio_ready camera=front stream=sd bytes=480 packets=3'

# A TCP-interleaved client: keyframe-gated video + 20 ms PCMA audio,
# continuous sequences, parameter sets ahead of the first IDR, clean teardown.
probe_url front/sd tcp 3 expect-audio=yes || fail "TCP client failed"
grep -q 'event=play .*camera=front stream=sd transport=tcp audio=1' "$base/svc.log" ||
    fail "TCP play with audio was not logged"

# A video-only client on an audio-enabled stream sets up only trackID=0 and
# must not receive any audio packets.
probe_url front/sd tcp 2 video-only || fail "video-only client failed"
grep -q 'event=play .*camera=front stream=sd transport=tcp audio=0' "$base/svc.log" ||
    fail "video-only play was not logged"

# A second client joins a running stream and leaves first; the other one
# keeps receiving across that teardown and, staying for more than five
# seconds, is sent sender reports for both tracks over TCP.
probe_url front/sd tcp 7 expect-audio=yes > "$base/long.out" 2>&1 &
long_pid=$!
sleep 1
probe_url front/sd tcp 2 expect-audio=yes > "$base/short.out" 2>&1 &
short_pid=$!
rc_long=0
wait "$long_pid" || rc_long=$?
rc_short=0
wait "$short_pid" || rc_short=$?
[ "$rc_short" -eq 0 ] || fail "second client failed: $(cat "$base/short.out")"
[ "$rc_long" -eq 0 ] || fail "first client failed: $(cat "$base/long.out")"
count=$(grep -c 'event=teardown' "$base/svc.log" || true)
[ "$count" -ge 4 ] || fail "expected four teardowns (got $count)"

# A UDP client: two-track session kept alive by receiver reports, sender
# reports received on both RTCP sockets, media never on the control socket.
probe_url front/sd udp 7 expect-audio=yes || fail "UDP client failed"
grep -q 'event=play .*camera=front stream=sd transport=udp audio=1' "$base/svc.log" ||
    fail "UDP play with audio was not logged"

# Unknown camera: refused at DESCRIBE, no session.
probe_url nope/sd tcp expect-describe=404 ||
    fail "unknown camera was not refused"

check_no_client_errors
check_no_secrets

# --- scenario: shutdown with a client attached -----------------------------

plays_before=$(grep -c 'event=play ' "$base/svc.log" || true)
probe_url front/sd tcp 30 > "$base/attached.out" 2>&1 &
attached_pid=$!
i=0
while [ "$plays_before" -eq "$(grep -c 'event=play ' "$base/svc.log" || true)" ] &&
    [ $i -lt 100 ]; do
    i=$((i + 1))
    sleep 0.1
done
[ "$plays_before" -lt "$(grep -c 'event=play ' "$base/svc.log" || true)" ] ||
    fail "the attached client never played"

stop_svc
grep -q 'component=rtsp event=stopped' "$base/svc.log" ||
    fail "the RTSP server was not shut down cleanly"
wait "$attached_pid" 2>/dev/null || true
check_no_secrets
stop_mock

# --- scenario: audio = off drops type-0x1a locally -------------------------

start_mock 0 stream:400 tone
write_conf "$mock_port" off
start_svc
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
probe_url front/sd tcp 2 expect-audio=no || fail "audio=off stream failed"
if grep -q 'event=audio_ready' "$base/svc.log"; then
    fail "audio_ready logged while audio = off"
fi
if grep -q '^badselector' "$base/mock.out"; then
    fail "cmd 301 did not send the 0x1000 selector when audio = off"
fi
# audio = off sends the app's sound/audio-enable command in its "off" form.
wait_mock '^audio_cmd off$'
check_no_client_errors
check_no_secrets
stop_svc
stop_mock

# --- scenario: A-law silence (0x55) is valid audio -------------------------

start_mock 0 stream:400 silence
write_conf "$mock_port" on
start_svc
wait_log 'event=audio_ready camera=front stream=sd bytes=480 packets=3'
probe_url front/sd tcp 2 expect-audio=yes || fail "silence audio stream failed"
if grep -q 'event=audio_dropped' "$base/svc.log"; then
    fail "silence audio triggered audio_dropped"
fi
check_no_client_errors
check_no_secrets
stop_svc
stop_mock

# --- scenario: malformed type-0x1a drops without affecting video -----------

start_mock 0 stream:400 malformed
write_conf "$mock_port" on
start_svc
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
wait_log 'event=audio_dropped camera=front stream=sd reason=malformed'
probe_url front/sd tcp 2 expect-audio=0 ||
    fail "video failed while malformed audio was dropped"
check_no_client_errors
check_no_secrets
stop_svc
stop_mock

# --- scenario: legacy type-0x16 disables audio without affecting video -----

start_mock 0 stream:400 legacy
write_conf "$mock_port" on
start_svc
wait_log 'event=h264_ready camera=front stream=sd profile_level_id=0x42c00c'
wait_log 'event=audio_unsupported camera=front stream=sd'
probe_url front/sd tcp 2 expect-audio=no ||
    fail "video failed after legacy 0x16 audio disabled the audio track"
check_no_client_errors
check_no_secrets
stop_svc
stop_mock

# --- scenario: audio stops mid-stream while video continues ----------------

start_mock 0 stream:400 stop
write_conf "$mock_port" on
start_svc
wait_log 'event=audio_ready camera=front stream=sd bytes=480 packets=3'
probe_url front/sd tcp 3 expect-audio=yes ||
    fail "video failed after audio stopped mid-stream"
check_no_client_errors
check_no_secrets
stop_svc
stop_mock

echo "rtsp integration tests passed"
