#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Optional M4 acceptance test (PLAN.md section 19: "ffprobe/VLC play mock
# stream"): VLC's live555 client plays the mock camera through the service
# over TCP interleaved and over UDP and remuxes what it demuxes into a
# file. live555 sends its RTCP receiver report behind its requests on the
# same connection, which is the interleaving that the in-tree client and
# ffprobe do not produce; any request the service rejects fails the test.
# Runs only where VLC is installed. The remuxed files are checked with
# ffprobe and ffmpeg when a fifth argument names ffprobe.
# args: <service binary> <mock camera binary> <rtsp probe binary> <cvlc>
#       [<ffprobe>]

set -eu

svc=$1
mock=$2
probe=$3
cvlc=$4
ffprobe=${5:-}
base=$(pwd)/vlc-work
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

# The regression signal is a request the service rejects: live555 sends
# its RTCP receiver report behind a request on the same connection, and a
# parser that mistakes those bytes for request text answers 400. The close
# reason is not a signal: VLC may exit while media is still being written
# to it, which is a plain client hang-up.
check_log() {
    if grep -qE 'event=(bad_request|assert_failed|client_slow|queue_full)' \
        "$base/svc.log"; then
        fail "a VLC session hit a server-side error: $(grep -E 'event=(bad_request|assert_failed|client_slow|queue_full)' "$base/svc.log" | sed 's/^ts=[^ ]* //' | head -n 1)"
    fi
}

# Three sessions per transport: the receiver report lands in the same read
# as a request only some of the time, so one session is not enough.
for transport in tcp udp; do
    if [ "$transport" = tcp ]; then
        extra=--rtsp-tcp
    else
        extra=
    fi
    n=0
    while [ $n -lt 3 ]; do
        out=$base/out-$transport-$n.mkv
        # VLC plays for three seconds and exits; Matroska carries both H.264
        # and PCMA (MPEG-TS drops G.711 A-law). The timeout only bounds a
        # VLC that fails to stop; its exit status is not meaningful.
        timeout 25 "$cvlc" $extra --play-and-exit --run-time 3 \
            "rtsp://127.0.0.1:$rtsp_port/cam/front/sd" \
            --sout "#std{access=file,mux=mkv,dst=$out}" \
            > "$base/vlc-$transport-$n.log" 2>&1 || true
        [ -f "$out" ] || fail "VLC demuxed nothing over $transport"
        size=$(wc -c < "$out")
        [ "$size" -gt 2000 ] ||
            fail "VLC demuxed only $size bytes over $transport"
        if [ -n "$ffprobe" ]; then
            vinfo=$("$ffprobe" -v error -select_streams v \
                -show_entries stream=codec_name,width,height \
                -of csv=p=0 "$out") ||
                fail "ffprobe cannot read video VLC demuxed over $transport"
            [ "$vinfo" = "h264,160,90" ] ||
                fail "ffprobe saw video '$vinfo' in the VLC $transport remux"
            ainfo=$("$ffprobe" -v error -select_streams a \
                -show_entries stream=codec_name,sample_rate,channels \
                -of csv=p=0 "$out") ||
                fail "ffprobe cannot read audio VLC demuxed over $transport"
            [ "$ainfo" = "pcm_alaw,8000,1" ] ||
                fail "ffprobe saw audio '$ainfo' in the VLC $transport remux"
        fi
        check_log
        n=$((n + 1))
    done
done

plays=$(grep -c 'event=play ' "$base/svc.log" || true)
[ "$plays" -eq 6 ] || fail "expected six PLAY requests (got $plays)"
closed=$(grep -c 'event=closed ' "$base/svc.log" || true)
[ "$closed" -eq 6 ] || fail "expected six closed sessions (got $closed)"

kill -TERM "$svc_pid"
rc=0
wait "$svc_pid" || rc=$?
svc_pid=0
[ "$rc" -eq 0 ] || fail "service did not exit cleanly (rc=$rc)"

echo "vlc integration tests passed"
