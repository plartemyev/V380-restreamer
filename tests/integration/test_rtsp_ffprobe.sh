#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Optional M4 acceptance test (PLAN.md section 19: "ffprobe/VLC play mock
# stream"): a real FFmpeg client plays the mock camera through the
# service over TCP interleaved and over UDP. ffprobe must recognise the
# H.264 stream and its size, and ffmpeg must decode two seconds without a
# single error. Runs only where ffprobe and ffmpeg are installed.
# args: <service binary> <mock camera binary> <rtsp probe binary> <ffprobe>

set -eu

svc=$1
mock=$2
probe=$3
ffprobe=$4
ffmpeg=${ffprobe%ffprobe}ffmpeg
base=$(pwd)/ffprobe-work
svc_pid=0
mock_pid=0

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
printf 's3cr3t-PW!\n' > "$pw"
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

[ -x "$ffmpeg" ] || fail "ffmpeg not found next to ffprobe ($ffmpeg)"

"$mock" 0 1001 stream:1000 > "$base/mock.out" 2>&1 &
mock_pid=$!
i=0
while [ $i -lt 50 ]; do
    if grep -q '^ready ' "$base/mock.out" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
grep -q '^ready ' "$base/mock.out" || fail "mock did not become ready"
mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$base/mock.out")
rtsp_port=$("$probe" --free-port)
printf '[server]\nbind = 127.0.0.1\nrtsp_port = %s\n[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n' \
    "$rtsp_port" "$mock_port" "$pw" > "$base/v380.conf"

"$svc" --config "$base/v380.conf" > "$base/svc.log" 2>&1 &
svc_pid=$!
i=0
while [ $i -lt 150 ]; do
    if grep -q 'event=h264_ready camera=front stream=sd' "$base/svc.log" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
grep -q 'event=h264_ready camera=front stream=sd' "$base/svc.log" ||
    fail "service never streamed: $(tail -n 3 "$base/svc.log")"

url=rtsp://127.0.0.1:$rtsp_port/cam/front/sd
for transport in tcp udp; do
    # The mock clip is 160x90 H.264 (tests/mock/mock_clip.h).
    out=$("$ffprobe" -v error -rtsp_transport "$transport" -i "$url" \
        -show_entries stream=codec_name,width,height -of csv=p=0) ||
        fail "ffprobe could not open the $transport stream"
    [ "$out" = "h264,160,90" ] || fail "ffprobe saw '$out' over $transport"
    # -err_detect explode turns any decode error into a failure.
    "$ffmpeg" -v error -err_detect explode -rtsp_transport "$transport" \
        -i "$url" -t 2 -f null - > "$base/decode.$transport" 2>&1 ||
        fail "ffmpeg could not decode the $transport stream: $(cat "$base/decode.$transport")"
done

kill -TERM "$svc_pid"
rc=0
wait "$svc_pid" || rc=$?
svc_pid=0
[ "$rc" -eq 0 ] || fail "service did not exit cleanly (rc=$rc)"
if grep -qE 'event=(bad_request|client_slow|queue_full|assert_failed)' "$base/svc.log"; then
    fail "a client hit a server-side error"
fi

echo "ffprobe integration tests passed"
