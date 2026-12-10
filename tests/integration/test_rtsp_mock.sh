#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: RTSP against the mock camera (PLAN.md sections 17 and
# 19, M4 acceptance). Scenarios: a TCP-interleaved client plays the mock
# stream, a second client joins it and leaves early without disturbing the
# first, a UDP client keeps its session alive with receiver reports and is
# sent a sender report, an unknown stream is refused, and the service
# shuts down cleanly while a client is still attached. The mock now sends
# a non-zero media header, so the stream reaching the clients also shows
# that the decoder skips it. Every scenario asserts that no secret
# material appears in the logs.
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/rtsp-work
pwtext='s3cr3t-PW!'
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

start_mock() { # $1=port (0 = ephemeral), $2=mode
    "$mock" "$1" 1001 "$2" > "$base/mock.out" 2>&1 &
    mock_pid=$!
    i=0
    while [ $i -lt 50 ]; do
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

write_conf() { # $1=camera port; the listener takes a free loopback port
    rtsp_port=$("$probe" --free-port)
    printf '[server]\nbind = 127.0.0.1\nrtsp_port = %s\n[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n' \
        "$rtsp_port" "$1" "$pw" > "$base/v380.conf"
}

start_svc() {
    : > "$base/svc.log"
    "$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
    svc_pid=$!
    i=0
    while [ $i -lt 50 ]; do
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

# A TCP-interleaved client: keyframe-gated start, continuous sequence,
# parameter sets ahead of the first IDR, clean teardown.
probe_url front/sd tcp 3 || fail "TCP client failed"
grep -q 'event=play .*camera=front stream=sd transport=tcp' "$base/svc.log" ||
    fail "TCP play was not logged"

# A second client joins a running stream and leaves first; the other one
# keeps receiving across that teardown and, staying for more than five
# seconds, is sent a sender report over TCP.
probe_url front/sd tcp 7 > "$base/long.out" 2>&1 &
long_pid=$!
sleep 1
probe_url front/sd tcp 2 > "$base/short.out" 2>&1 &
short_pid=$!
rc_long=0
wait "$long_pid" || rc_long=$?
rc_short=0
wait "$short_pid" || rc_short=$?
[ "$rc_short" -eq 0 ] || fail "second client failed: $(cat "$base/short.out")"
[ "$rc_long" -eq 0 ] || fail "first client failed: $(cat "$base/long.out")"
count=$(grep -c 'event=teardown' "$base/svc.log" || true)
[ "$count" -ge 3 ] || fail "expected three teardowns (got $count)"

# A UDP client: session kept alive by receiver reports, sender report
# received, media never on the control connection.
probe_url front/sd udp 7 || fail "UDP client failed"
grep -q 'event=play .*camera=front stream=sd transport=udp' "$base/svc.log" ||
    fail "UDP play was not logged"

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
[ "$rc" -eq 0 ] || fail "service did not exit cleanly with a client attached (rc=$rc)"
grep -q 'component=rtsp event=stopped' "$base/svc.log" ||
    fail "the RTSP server was not shut down cleanly"
wait "$attached_pid" 2>/dev/null || true
check_no_secrets

echo "rtsp integration tests passed"
