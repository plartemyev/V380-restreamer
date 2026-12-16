#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Optional M4/M5 acceptance test (PLAN.md section 19: "ffprobe shows
# H.264 + PCMA 8 kHz mono; audio plays in ffmpeg/VLC and stays aligned with
# video"): a real FFmpeg client plays the mock camera through the service
# over TCP interleaved and over UDP. ffprobe must recognise both tracks,
# ffmpeg must decode two seconds without error, and a 3 s remux must keep
# video and audio timelines aligned. Runs only where ffprobe and ffmpeg are
# installed.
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
export MOCK_PASSWORD='s3cr3t-PW!' # the mock decrypts the cmd 1167 envelope
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

[ -x "$ffmpeg" ] || fail "ffmpeg not found next to ffprobe ($ffmpeg)"

"$mock" 0 1001 stream:1000 > "$base/mock.out" 2>&1 &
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
rtsp_port=$("$probe" --free-port)
http_port=$("$probe" --free-port)
while [ "$http_port" = "$rtsp_port" ]; do http_port=$("$probe" --free-port); done
printf '[server]\nbind = 127.0.0.1\nrtsp_port = %s\nhttp_port = %s\nstream_mode = always\n[camera front]\nid = 12345\nip = 127.0.0.1\nport = %s\nstreams = sd\npassword_file = %s\n' \
    "$rtsp_port" "$http_port" "$mock_port" "$pw" > "$base/v380.conf"

"$svc" --config "$base/v380.conf" > "$base/svc.log" 2>&1 &
svc_pid=$!
i=0
while [ $i -lt 150 ]; do
    if grep -q 'event=h264_ready camera=front stream=sd' "$base/svc.log" 2>/dev/null &&
        grep -q 'event=audio_ready camera=front stream=sd' "$base/svc.log" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
grep -q 'event=h264_ready camera=front stream=sd' "$base/svc.log" ||
    fail "service never streamed video: $(tail -n 3 "$base/svc.log")"
grep -q 'event=audio_ready camera=front stream=sd' "$base/svc.log" ||
    fail "service never streamed audio: $(tail -n 3 "$base/svc.log")"

url=rtsp://127.0.0.1:$rtsp_port/cam/front/sd
for transport in tcp udp; do
    # The mock clip is 160x90 H.264 + 8 kHz mono G.711 A-law (PCMA).
    vout=$("$ffprobe" -v error -rtsp_transport "$transport" -i "$url" \
        -select_streams v -show_entries stream=codec_name,width,height \
        -of csv=p=0) ||
        fail "ffprobe could not open the $transport video stream"
    [ "$vout" = "h264,160,90" ] || fail "ffprobe saw video '$vout' over $transport"
    aout=$("$ffprobe" -v error -rtsp_transport "$transport" -i "$url" \
        -select_streams a \
        -show_entries stream=codec_name,sample_rate,channel_layout \
        -of csv=p=0) ||
        fail "ffprobe could not open the $transport audio stream"
    [ "$aout" = "pcm_alaw,8000,mono" ] ||
        fail "ffprobe saw audio '$aout' over $transport"
    # -err_detect explode turns any decode error on either track into a failure.
    "$ffmpeg" -v error -err_detect explode -rtsp_transport "$transport" \
        -i "$url" -t 2 -f null - > "$base/decode.$transport" 2>&1 ||
        fail "ffmpeg could not decode the $transport stream: $(cat "$base/decode.$transport")"
    # Remux 3 s into Matroska and verify both tracks stay aligned in time.
    mkv=$base/av.$transport.mkv
    "$ffmpeg" -v error -rtsp_transport "$transport" -i "$url" -t 3 \
        -c copy "$mkv" -y > "$base/remux.$transport" 2>&1 ||
        fail "ffmpeg could not remux $transport: $(cat "$base/remux.$transport")"
    vspan=$("$ffprobe" -v error -select_streams v -show_entries packet=pts_time \
        -of csv=p=0 "$mkv" | awk 'NR==1{f=$1} {l=$1; n++} END{printf "%d %.3f %.3f", n+0, f+0, (l-f)+0}')
    aspan=$("$ffprobe" -v error -select_streams a -show_entries packet=pts_time \
        -of csv=p=0 "$mkv" | awk 'NR==1{f=$1} {l=$1; n++} END{printf "%d %.3f %.3f", n+0, f+0, (l-f)+0}')
    awk -v vs="$vspan" -v as="$aspan" 'BEGIN {
        split(vs, v, " "); split(as, a, " ");
        if (v[1] < 20 || a[1] < 60) exit 1;
        if (v[3] < 1.5 || a[3] < 1.5) exit 2;
        df = v[2] - a[2]; if (df < 0) df = -df;
        ds = v[3] - a[3]; if (ds < 0) ds = -ds;
        if (df > 0.6 || ds > 0.6) exit 3;
    }' || fail "A/V alignment check failed over $transport (video=[$vspan] audio=[$aspan])"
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
