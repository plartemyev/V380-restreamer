#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Mock soak test harness (PLAN.md sections 17 and 19, M6 acceptance):
#   4 mock cameras x 2 streams (SD + HD = 8 concurrent streams), audio enabled,
#   and 8 concurrent RTSP clients (TCP + UDP mix with periodic client churn).
# Monitors VmRSS, open file descriptors, CPU ticks, and service logs at a
# fixed cadence and fails if RSS exceeds 128 MiB, FD count leaks upward, any
# client errors out, or any assertion/secret violation occurs.
#
# Usage:
#   SOAK_SECONDS=86400 tests/integration/soak_mock.sh \
#       build/src/v380-restreamer build/tests/mock/mock_camera \
#       build/tests/integration/rtsp_probe
#
# Defaults: SOAK_SECONDS=86400 (24 h), SAMPLE_INTERVAL=30, CLIENT_CYCLE=20,
#           MAX_RSS_KB=131072 (128 MiB), MAX_FD_GROWTH=16.

set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <service binary> <mock_camera binary> <rtsp_probe binary>" >&2
    exit 2
fi

svc=$1
mock=$2
probe=$3
soak_seconds=${SOAK_SECONDS:-86400}
sample_interval=${SAMPLE_INTERVAL:-30}
client_cycle=${CLIENT_CYCLE:-20}
max_rss_kb=${MAX_RSS_KB:-131072}
max_fd_growth=${MAX_FD_GROWTH:-16}

base=${SOAK_WORKDIR:-$(pwd)/tmp/soak-work}
pwtext='s3cr3t-soak!'
export MOCK_PASSWORD="$pwtext"

svc_pid=0
mock_pids=""
client_pids=""

cleanup() {
    for p in $client_pids; do
        kill "$p" >/dev/null 2>&1 || true
    done
    for p in $client_pids; do
        wait "$p" 2>/dev/null || true
    done
    if [ "$svc_pid" -ne 0 ]; then
        kill "$svc_pid" >/dev/null 2>&1 || true
        wait "$svc_pid" 2>/dev/null || true
    fi
    for p in $mock_pids; do
        kill "$p" >/dev/null 2>&1 || true
    done
    for p in $mock_pids; do
        wait "$p" 2>/dev/null || true
    done
}
trap cleanup EXIT INT TERM

rm -rf "$base"
mkdir -p "$base"
pw=$base/soak.password
printf '%s\n' "$pwtext" > "$pw"
chmod 600 "$pw"

fail() {
    echo "SOAK FAIL: $1" >&2
    exit 1
}

start_mock_cam() { # $1=index (1..4); sets mock_port and appends to mock_pids
    idx=$1
    out=$base/mock${idx}.out
    : > "$out"
    "$mock" 0 1001 stream:0 tone > "$out" 2>&1 &
    pid=$!
    mock_pids="$mock_pids $pid"
    i=0
    while [ $i -lt 150 ]; do
        if grep -q '^ready ' "$out" 2>/dev/null; then
            mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$out")
            [ -n "$mock_port" ] || fail "mock camera $idx port not reported"
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "mock camera $idx did not become ready"
}

start_mock_cam 1; p1=$mock_port
start_mock_cam 2; p2=$mock_port
start_mock_cam 3; p3=$mock_port
start_mock_cam 4; p4=$mock_port
rtsp_port=$("$probe" --free-port)
http_port=$("$probe" --free-port)
while [ "$http_port" = "$rtsp_port" ]; do http_port=$("$probe" --free-port); done

cat > "$base/v380.conf" <<EOF
[server]
bind = 127.0.0.1
rtsp_port = $rtsp_port
http_port = $http_port
stream_mode = always

[camera cam1]
id = 10001
ip = 127.0.0.1
port = $p1
streams = sd,hd
password_file = $pw

[camera cam2]
id = 10002
ip = 127.0.0.1
port = $p2
streams = sd,hd
password_file = $pw

[camera cam3]
id = 10003
ip = 127.0.0.1
port = $p3
streams = sd,hd
password_file = $pw

[camera cam4]
id = 10004
ip = 127.0.0.1
port = $p4
streams = sd,hd
password_file = $pw
EOF

: > "$base/svc.log"
"$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
svc_pid=$!

i=0
while [ $i -lt 150 ]; do
    ready_v=$(grep -c 'event=h264_ready ' "$base/svc.log" || true)
    ready_a=$(grep -c 'event=audio_ready ' "$base/svc.log" || true)
    if [ "$ready_v" -ge 8 ] && [ "$ready_a" -ge 8 ]; then
        break
    fi
    kill -0 "$svc_pid" 2>/dev/null || fail "service exited during startup"
    i=$((i + 1))
    sleep 0.1
done
[ "$(grep -c 'event=h264_ready ' "$base/svc.log" || true)" -ge 8 ] ||
    fail "not all 8 streams reached h264_ready"
[ "$(grep -c 'event=audio_ready ' "$base/svc.log" || true)" -ge 8 ] ||
    fail "not all 8 streams reached audio_ready"

# Eight concurrent client loops, one per stream (4x TCP, 4x UDP), cycling
# every CLIENT_CYCLE seconds so connections, sessions, UDP ports, and pool
# chunks are continuously exercised over the full soak window.
run_client_worker() { # $1=id, $2=path, $3=transport, $4=end_epoch
    wid=$1
    path=$2
    tr=$3
    end_ts=$4
    errf=$base/client${wid}.err
    cycles=0
    while :; do
        now=$(date +%s)
        rem=$((end_ts - now))
        if [ "$rem" -le 1 ]; then
            break
        fi
        dur=$client_cycle
        if [ "$rem" -lt "$dur" ]; then
            dur=$rem
        fi
        if ! "$probe" "rtsp://127.0.0.1:$rtsp_port/cam/$path" "$tr" "$dur" \
                expect-audio=yes > "$base/client${wid}.out" 2>&1; then
            cp "$base/client${wid}.out" "$errf"
            exit 1
        fi
        cycles=$((cycles + 1))
    done
    printf 'ok cycles=%d\n' "$cycles" > "$base/client${wid}.done"
}

start_ts=$(date +%s)
end_ts=$((start_ts + soak_seconds))

run_client_worker 1 cam1/sd tcp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 2 cam1/hd udp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 3 cam2/sd udp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 4 cam2/hd tcp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 5 cam3/sd tcp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 6 cam3/hd udp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 7 cam4/sd udp "$end_ts" & client_pids="$client_pids $!"
run_client_worker 8 cam4/hd tcp "$end_ts" & client_pids="$client_pids $!"

metrics=$base/metrics.csv
printf 'elapsed_s,rss_kb,fds,utime_ticks,stime_ticks\n' > "$metrics"
base_fds=0
peak_rss_kb=0
peak_fds=0

sample_proc() {
    elapsed=$1
    kill -0 "$svc_pid" 2>/dev/null || fail "service died at t=${elapsed}s"
    rss_kb=$(awk '/^VmRSS:/ { print $2 }' "/proc/$svc_pid/status" 2>/dev/null || echo 0)
    fds=$(ls -1 "/proc/$svc_pid/fd" 2>/dev/null | wc -l)
    stat_fields=$(sed 's/.*) //' "/proc/$svc_pid/stat" 2>/dev/null | awk '{ print $12 " " $13 }' || echo "0 0")
    utime=${stat_fields%% *}
    stime=${stat_fields##* }
    printf '%d,%d,%d,%s,%s\n' "$elapsed" "$rss_kb" "$fds" "$utime" "$stime" >> "$metrics"
    printf 'soak t=%ds rss_kb=%d fds=%d utime=%s stime=%s\n' \
        "$elapsed" "$rss_kb" "$fds" "$utime" "$stime"
    if [ "$rss_kb" -gt "$peak_rss_kb" ]; then
        peak_rss_kb=$rss_kb
    fi
    if [ "$fds" -gt "$peak_fds" ]; then
        peak_fds=$fds
    fi
    if [ "$base_fds" -eq 0 ] && [ "$elapsed" -ge 5 ]; then
        base_fds=$fds
    fi
    if [ "$rss_kb" -gt "$max_rss_kb" ]; then
        fail "RSS ${rss_kb} KiB exceeded limit ${max_rss_kb} KiB at t=${elapsed}s"
    fi
    if [ "$base_fds" -gt 0 ] && [ "$((fds - base_fds))" -gt "$max_fd_growth" ]; then
        fail "FD count grew from $base_fds to $fds (limit +$max_fd_growth) at t=${elapsed}s"
    fi
    if grep -qE 'event=(assert_failed|bad_request|client_slow|queue_full)' "$base/svc.log"; then
        fail "service logged error: $(grep -E 'event=(assert_failed|bad_request|client_slow|queue_full)' "$base/svc.log" | head -n 1)"
    fi
}

sleep 5
while :; do
    now=$(date +%s)
    elapsed=$((now - start_ts))
    sample_proc "$elapsed"
    if [ "$now" -ge "$end_ts" ]; then
        break
    fi
    rem=$((end_ts - now))
    step=$sample_interval
    if [ "$rem" -lt "$step" ]; then
        step=$rem
    fi
    sleep "$step"
done

# Wait for all 8 client workers to finish cleanly.
for p in $client_pids; do
    rc=0
    wait "$p" || rc=$?
    if [ "$rc" -ne 0 ]; then
        fail "a client worker failed (see $base/client*.err)"
    fi
done
client_pids=""

# Final sample once all clients disconnected: FDs should return near baseline.
sample_proc "$(( $(date +%s) - start_ts ))"

kill -TERM "$svc_pid"
i=0
while kill -0 "$svc_pid" 2>/dev/null && [ $i -lt 60 ]; do
    i=$((i + 1))
    sleep 0.1
done
kill -0 "$svc_pid" 2>/dev/null && fail "service did not exit cleanly on SIGTERM"
rc=0
wait "$svc_pid" || rc=$?
svc_pid=0
[ "$rc" -eq 0 ] || fail "service exited with rc=$rc"

if grep -qF -- "$pwtext" "$base/svc.log"; then
    fail "password leaked into service log"
fi
if grep -qE 'ticket=|envelope=|session=' "$base/svc.log"; then
    fail "secret material leaked into service log"
fi
for idx in 1 2 3 4; do
    if grep -qE '^bad' "$base/mock${idx}.out"; then
        fail "mock $idx saw protocol violation: $(grep '^bad' "$base/mock${idx}.out" | head -n 1)"
    fi
done

printf 'SOAK PASS: duration=%ds peak_rss_kb=%d peak_fds=%d base_fds=%d metrics=%s\n' \
    "$soak_seconds" "$peak_rss_kb" "$peak_fds" "$base_fds" "$metrics"
