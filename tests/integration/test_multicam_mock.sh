#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: M6 multi-camera and parallel streams against mock cameras
# (PLAN.md sections 17 and 19, M6 acceptance). Scenarios:
#   1. Two cameras x parallel SD+HD (4 concurrent streams) in always mode with
#      concurrent TCP/UDP clients across all four streams and two clients on
#      the same stream, plus per-stream and server stats checks.
#   2. stream_mode = on_demand: all streams stay IDLE at startup (zero camera
#      connections), the first RTSP client wakes only the requested stream with
#      H.264 + PCMA audio, disconnecting returns the stream to IDLE after the
#      linger grace period, and a second wave wakes multiple streams cleanly.
#   3. Slow-client backpressure isolation: against heavy (~1.3 MiB/s) mock
#      cameras, a stalled TCP client is disconnected with event=client_slow
#      while healthy clients on the same stream and another camera continue
#      with zero drops and zero sequence gaps.
#   4. Camera failure and reconnect isolation: restarting one camera's mock
#      mid-stream does not disturb a client on the other camera, and an active
#      client on the restarted camera survives stream_down and resumes cleanly
#      after reconnect.
# Every scenario asserts that no secrets or assertion failures appear in logs.
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/multicam-work
pwtext='s3cr3t-M6!'
export MOCK_PASSWORD="$pwtext"
svc_pid=0
mock1_pid=0
mock2_pid=0
rtsp_port=0

cleanup() {
    if [ "$svc_pid" -ne 0 ]; then
        kill "$svc_pid" >/dev/null 2>&1 || true
        wait "$svc_pid" 2>/dev/null || true
    fi
    if [ "$mock1_pid" -ne 0 ]; then
        kill "$mock1_pid" >/dev/null 2>&1 || true
        wait "$mock1_pid" 2>/dev/null || true
    fi
    if [ "$mock2_pid" -ne 0 ]; then
        kill "$mock2_pid" >/dev/null 2>&1 || true
        wait "$mock2_pid" 2>/dev/null || true
    fi
    rm -rf "$base"
}
trap cleanup EXIT INT TERM

rm -rf "$base"
mkdir -p "$base"
pw=$base/cam.password
printf '%s\n' "$pwtext" > "$pw"
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

start_mock_into() { # $1=name (1 or 2), $2=port (0=ephemeral), $3=mode, [$4=audio]
    idx=$1
    port=$2
    mode=$3
    audio=${4:-tone}
    out=$base/mock${idx}.out
    : > "$out"
    "$mock" "$port" 1001 "$mode" "$audio" > "$out" 2>&1 &
    pid=$!
    if [ "$idx" -eq 1 ]; then
        mock1_pid=$pid
    else
        mock2_pid=$pid
    fi
    i=0
    while [ $i -lt 150 ]; do
        if grep -q '^ready ' "$out" 2>/dev/null; then
            p=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$out")
            [ -n "$p" ] || fail "mock $idx port not reported"
            if [ "$idx" -eq 1 ]; then
                mock1_port=$p
            else
                mock2_port=$p
            fi
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "mock $idx did not become ready"
}

stop_mock_idx() { # $1=1 or 2
    if [ "$1" -eq 1 ] && [ "$mock1_pid" -ne 0 ]; then
        kill "$mock1_pid" >/dev/null 2>&1 || true
        wait "$mock1_pid" 2>/dev/null || true
        mock1_pid=0
    elif [ "$1" -eq 2 ] && [ "$mock2_pid" -ne 0 ]; then
        kill "$mock2_pid" >/dev/null 2>&1 || true
        wait "$mock2_pid" 2>/dev/null || true
        mock2_pid=0
    fi
}

write_two_cam_conf() { # $1=stream_mode (always|on_demand), $2=port1, $3=port2
    rtsp_port=$("$probe" --free-port)
    http_port=$("$probe" --free-port)
    while [ "$http_port" = "$rtsp_port" ]; do http_port=$("$probe" --free-port); done
    cat > "$base/v380.conf" <<EOF
[server]
bind = 127.0.0.1
rtsp_port = $rtsp_port
http_port = $http_port
stream_mode = $1

[camera front]
id = 12345
ip = 127.0.0.1
port = $2
streams = sd,hd
password_file = $pw

[camera drive]
id = 67890
ip = 127.0.0.1
port = $3
streams = sd,hd
password_file = $pw
EOF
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

check_no_secrets_or_asserts() {
    if grep -qF -- "$pwtext" "$base/svc.log"; then
        fail "password text leaked into the log"
    fi
    if grep -qE 'ticket=|envelope=|session=' "$base/svc.log"; then
        fail "ticket, session, or envelope material logged"
    fi
    if grep -q 'event=assert_failed' "$base/svc.log"; then
        fail "assertion failure logged: $(grep 'event=assert_failed' "$base/svc.log" | head -n 1)"
    fi
    for f in "$base/mock1.out" "$base/mock2.out"; do
        if [ -f "$f" ] && grep -qE '^bad' "$f"; then
            fail "mock reported protocol violation: $(grep '^bad' "$f" | head -n 1)"
        fi
    done
}

probe_url() {
    url=$1
    shift
    "$probe" "rtsp://127.0.0.1:$rtsp_port/cam/$url" "$@"
}

# --- scenario 1: 2 cameras x SD+HD parallel streaming (always mode) ----------

start_mock_into 1 0 stream:0 tone
start_mock_into 2 0 stream:0 tone
write_two_cam_conf always "$mock1_port" "$mock2_port"
start_svc

wait_log 'event=h264_ready camera=front stream=sd'
wait_log 'event=h264_ready camera=front stream=hd'
wait_log 'event=h264_ready camera=drive stream=sd'
wait_log 'event=h264_ready camera=drive stream=hd'
wait_log 'event=audio_ready camera=front stream=sd'
wait_log 'event=audio_ready camera=front stream=hd'
wait_log 'event=audio_ready camera=drive stream=sd'
wait_log 'event=audio_ready camera=drive stream=hd'

# Five concurrent clients across all four streams (mix of TCP and UDP, plus
# two simultaneous clients on front/sd).
probe_url front/sd tcp 4 expect-audio=yes > "$base/c1.out" 2>&1 &
p1=$!
probe_url front/sd udp 4 expect-audio=yes > "$base/c2.out" 2>&1 &
p2=$!
probe_url front/hd udp 4 expect-audio=yes > "$base/c3.out" 2>&1 &
p3=$!
probe_url drive/sd tcp 4 expect-audio=yes > "$base/c4.out" 2>&1 &
p4=$!
probe_url drive/hd tcp 4 expect-audio=yes > "$base/c5.out" 2>&1 &
p5=$!

for pair in "1:$p1" "2:$p2" "3:$p3" "4:$p4" "5:$p5"; do
    cid=${pair%%:*}
    pid=${pair##*:}
    rc=0
    wait "$pid" || rc=$?
    [ "$rc" -eq 0 ] || fail "parallel client $cid failed: $(cat "$base/c${cid}.out")"
done

stop_svc
# Per-stream stats must be emitted for all four streams with zero drops.
grep -qE 'component=stats event=server_stats .*connections=5 .*bad_requests=0 slow_clients=0' "$base/svc.log" ||
    fail "server_stats missing or unexpected in always-mode run"
for s in 'front stream=sd' 'front stream=hd' 'drive stream=sd' 'drive stream=hd'; do
    grep -qE "component=stats event=stream_stats camera=$s .*video=[1-9][0-9]* .*audio=[1-9][0-9]* .*rtsp_video_dropped=0 rtsp_audio_packets=[1-9][0-9]* rtsp_audio_dropped=0" "$base/svc.log" ||
        fail "stream_stats missing or unexpected for $s"
done
if grep -qE 'event=(bad_request|client_slow|queue_full)' "$base/svc.log"; then
    fail "unexpected client error in parallel run"
fi
check_no_secrets_or_asserts
stop_mock_idx 1
stop_mock_idx 2

# --- scenario 2: stream_mode = on_demand lifecycle ---------------------------

start_mock_into 1 0 stream:0 tone
start_mock_into 2 0 stream:0 tone
write_two_cam_conf on_demand "$mock1_port" "$mock2_port"
start_svc

# At startup with zero RTSP clients, no stream may connect.
sleep 1.5
if grep -qE 'event=(auth_ok|stream_up|stream_demand)' "$base/svc.log"; then
    fail "on_demand connected a camera before any RTSP client arrived"
fi
if grep -q '^media_done' "$base/mock1.out" "$base/mock2.out"; then
    fail "mock received media login while on_demand had zero clients"
fi

# First client requests only front/sd: wakes front/sd and delivers H.264+PCMA,
# leaving front/hd, drive/sd, and drive/hd untouched.
probe_url front/sd tcp 3 expect-audio=yes > "$base/od1.out" 2>&1 ||
    fail "on_demand first client failed: $(cat "$base/od1.out")"
wait_log 'event=stream_demand camera=front stream=sd'
wait_log 'event=stream_up camera=front stream=sd'
if grep -qE 'event=stream_up camera=(front stream=hd|drive )' "$base/svc.log"; then
    fail "on_demand started an unrequested stream"
fi

# After the client leaves, front/sd returns to IDLE once the 5 s linger elapses.
wait_log 'event=stream_idle camera=front stream=sd reason=no_subscribers'

# A second wave wakes front/sd again and also wakes drive/hd in parallel.
probe_url front/sd tcp 3 expect-audio=yes > "$base/od2.out" 2>&1 &
p1=$!
probe_url drive/hd udp 3 expect-audio=yes > "$base/od3.out" 2>&1 &
p2=$!
rc1=0; wait "$p1" || rc1=$?
rc2=0; wait "$p2" || rc2=$?
[ "$rc1" -eq 0 ] || fail "on_demand second front/sd client failed: $(cat "$base/od2.out")"
[ "$rc2" -eq 0 ] || fail "on_demand drive/hd client failed: $(cat "$base/od3.out")"

wait_log 'event=stream_idle camera=drive stream=hd reason=no_subscribers'
count_idle=$(grep -c 'event=stream_idle camera=front stream=sd' "$base/svc.log" || true)
i=0
while [ "$count_idle" -lt 2 ] && [ $i -lt 100 ]; do
    i=$((i + 1))
    sleep 0.1
    count_idle=$(grep -c 'event=stream_idle camera=front stream=sd' "$base/svc.log" || true)
done
[ "$count_idle" -ge 2 ] || fail "front/sd did not return to IDLE after second wave (count=$count_idle)"

stop_svc
if grep -qE 'event=(bad_request|client_slow|queue_full)' "$base/svc.log"; then
    fail "unexpected client error in on_demand run"
fi
check_no_secrets_or_asserts
stop_mock_idx 1
stop_mock_idx 2

# --- scenario 3: slow client backpressure isolation --------------------------

start_mock_into 1 0 heavy:0 tone
start_mock_into 2 0 heavy:0 tone
write_two_cam_conf always "$mock1_port" "$mock2_port"
start_svc

wait_log 'event=h264_ready camera=front stream=sd'
wait_log 'event=h264_ready camera=drive stream=sd'
wait_log 'event=audio_ready camera=front stream=sd'
wait_log 'event=audio_ready camera=drive stream=sd'

# Start one stalled TCP client on front/sd alongside two healthy clients
# (one on the exact same stream front/sd, one on drive/sd).
probe_url front/sd tcp slow=14 > "$base/slow.out" 2>&1 &
pslow=$!
probe_url front/sd tcp 14 expect-audio=yes > "$base/good1.out" 2>&1 &
pgood1=$!
probe_url drive/sd tcp 14 expect-audio=yes > "$base/good2.out" 2>&1 &
pgood2=$!

rc_slow=0; wait "$pslow" || rc_slow=$?
rc_g1=0; wait "$pgood1" || rc_g1=$?
rc_g2=0; wait "$pgood2" || rc_g2=$?

[ "$rc_slow" -eq 0 ] || fail "slow client was not disconnected by server: $(cat "$base/slow.out")"
[ "$rc_g1" -eq 0 ] || fail "healthy client on same stream failed under backpressure: $(cat "$base/good1.out")"
[ "$rc_g2" -eq 0 ] || fail "healthy client on second camera failed under backpressure: $(cat "$base/good2.out")"

grep -qE 'event=(client_slow|queue_full) .*camera=front' "$base/svc.log" ||
    fail "server did not log client_slow/queue_full for the stalled client"

stop_svc
grep -qE 'component=stats event=server_stats .*slow_clients=1' "$base/svc.log" ||
    fail "server_stats did not record slow_clients=1"
grep -qE 'component=stats event=stream_stats camera=drive stream=sd .*rtsp_video_dropped=0' "$base/svc.log" ||
    fail "drive/sd unexpectedly dropped packets during front/sd slow client"
check_no_secrets_or_asserts
stop_mock_idx 1
stop_mock_idx 2

# --- scenario 4: camera restart / reconnect isolation ------------------------

start_mock_into 1 0 stream:0 tone
start_mock_into 2 0 stream:0 tone
cam1_port=$mock1_port
write_two_cam_conf always "$cam1_port" "$mock2_port"
start_svc

wait_log 'event=h264_ready camera=front stream=sd'
wait_log 'event=h264_ready camera=drive stream=sd'
wait_log 'event=audio_ready camera=front stream=sd'
wait_log 'event=audio_ready camera=drive stream=sd'

# Both cameras have active RTSP clients. Mid-stream, restart camera 1 on the
# same port; camera 2's client must stay completely unaffected and camera 1's
# client must survive stream_down and resume after reconnect.
probe_url front/sd tcp 8 expect-audio=yes > "$base/rec1.out" 2>&1 &
pr1=$!
probe_url drive/sd tcp 8 expect-audio=yes > "$base/rec2.out" 2>&1 &
pr2=$!

sleep 2
stop_mock_idx 1
wait_log 'event=stream_down camera=front stream=sd'
start_mock_into 1 "$cam1_port" stream:0 tone

rc_r1=0; wait "$pr1" || rc_r1=$?
rc_r2=0; wait "$pr2" || rc_r2=$?
[ "$rc_r2" -eq 0 ] || fail "drive/sd client was affected by front restart: $(cat "$base/rec2.out")"
[ "$rc_r1" -eq 0 ] || fail "front/sd client did not survive camera reconnect: $(cat "$base/rec1.out")"

ups=$(grep -c 'event=stream_up camera=front stream=sd' "$base/svc.log" || true)
[ "$ups" -ge 2 ] || fail "front/sd did not reconnect (stream_up count=$ups)"

stop_svc
grep -qE 'component=stats event=stream_stats camera=front stream=sd .*stream_ups=[2-9].*reconnects=[1-9]' "$base/svc.log" ||
    fail "front/sd stats did not record reconnect"
grep -qE 'component=stats event=stream_stats camera=drive stream=sd .*reconnects=0' "$base/svc.log" ||
    fail "drive/sd unexpectedly reconnected during front restart"
check_no_secrets_or_asserts
stop_mock_idx 1
stop_mock_idx 2

echo "multicam integration tests passed"
