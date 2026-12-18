#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: M7 HTTP health/readyz/metrics, ONVIF Device/Media/PTZ,
# audio-configuration consistency with SDP, capability-gated PTZ, 16-byte
# wire PTZ delivery to the mock camera, auto-stop, rate limit, and XML
# security rejection (PLAN.md sections 12, 17, 19).
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/http-onvif-work
pwtext='s3cr3t-M7!'
export MOCK_PASSWORD="$pwtext"
svc_pid=0
mock1_pid=0
mock2_pid=0
rtsp_port=0
http_port=0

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

start_mock() { # $1=idx(1|2), $2=noptz(0|1)
    idx=$1
    noptz=$2
    out=$base/mock${idx}.out
    : > "$out"
    MOCK_NO_PTZ="$noptz" "$mock" 0 1001 stream:0 tone > "$out" 2>&1 &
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

stop_mocks() {
    for p in "$mock1_pid" "$mock2_pid"; do
        if [ "$p" -ne 0 ]; then
            kill "$p" >/dev/null 2>&1 || true
            wait "$p" 2>/dev/null || true
        fi
    done
    mock1_pid=0
    mock2_pid=0
}

write_conf() { # $1=stream_mode, $2=port1, $3=port2, [$4=front ptz_step: on|off]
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
audio = on
ptz_step = ${4:-off}
password_file = $pw

[camera drive]
id = 67890
ip = 127.0.0.1
port = $3
streams = hd
audio = off
password_file = $pw
EOF
}

start_svc() {
    : > "$base/svc.log"
    "$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
    svc_pid=$!
    i=0
    while [ $i -lt 150 ]; do
        if grep -q 'component=http event=listening' "$base/svc.log" 2>/dev/null; then
            return 0
        fi
        kill -0 "$svc_pid" 2>/dev/null || break
        i=$((i + 1))
        sleep 0.1
    done
    fail "service did not start HTTP listener: $(tail -n 5 "$base/svc.log")"
}

stop_svc() {
    kill -TERM "$svc_pid"
    i=0
    while kill -0 "$svc_pid" 2>/dev/null && [ $i -lt 60 ]; do
        i=$((i + 1))
        sleep 0.1
    done
    kill -0 "$svc_pid" 2>/dev/null && fail "service did not exit on SIGTERM"
    rc=0
    wait "$svc_pid" || rc=$?
    svc_pid=0
    [ "$rc" -eq 0 ] || fail "service exited with rc=$rc"
}

wait_log() {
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

wait_mock() { # $1=file, $2=regex
    i=0
    while [ $i -lt 100 ]; do
        if grep -qE -- "$2" "$1"; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.1
    done
    fail "timeout waiting for mock pattern '$2' in $1"
}

# HTTP helper using python3 stdlib: prints status on line 1, body to $base/resp
http_req() { # $1=method, $2=path, [$3=body]
    python3 -I - "$http_port" "$1" "$2" "${3:-}" "$base/resp" <<'PY'
import http.client, sys
port, method, path, body, out_path = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
headers = {"Host": f"127.0.0.1:{port}"}
if method == "POST":
    headers["Content-Type"] = "application/soap+xml; charset=utf-8"
conn.request(method, path, body=body.encode("utf-8") if body else None, headers=headers)
resp = conn.getresponse()
data = resp.read()
conn.close()
with open(out_path, "wb") as f:
    f.write(data)
print(resp.status)
PY
}

soap_post() { # $1=path, $2=inner body XML
    xml="<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\" xmlns:tptz=\"http://www.onvif.org/ver20/ptz/wsdl\" xmlns:tt=\"http://www.onvif.org/ver10/schema\"><s:Body>$2</s:Body></s:Envelope>"
    http_req POST "$1" "$xml"
}

check_no_secrets_or_asserts() {
    if grep -qF -- "$pwtext" "$base/svc.log"; then
        fail "password leaked into service log"
    fi
    if grep -qE 'ticket=|envelope=|session=' "$base/svc.log"; then
        fail "secret material leaked into service log"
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

# --- scenario 1: on_demand idle -> /healthz 200, /readyz 503, PTZ 503 --------

start_mock 1 0
start_mock 2 1
write_conf on_demand "$mock1_port" "$mock2_port"
start_svc

st=$(http_req GET /healthz)
[ "$st" = "200" ] || fail "/healthz returned $st"
grep -q '^ok$' "$base/resp" || fail "/healthz body unexpected"

st=$(http_req GET /readyz)
[ "$st" = "503" ] || fail "/readyz while idle returned $st, expected 503"

# Verify GetProfiles in cold on_demand advertises audio for front and omits it for drive.
st=$(soap_post /onvif/media_service '<trt:GetProfiles/>')
[ "$st" = "200" ] || fail "GetProfiles returned $st"
grep -q 'token="aec_front_sd"' "$base/resp" || fail "front_sd missing audio config"
if grep -q 'token="aec_drive_hd"' "$base/resp"; then
    fail "drive_hd advertised audio config despite audio=off"
fi

# With no active stream, PTZ reports the missing stream (503), not a
# capability error, even before the camera's capabilities are known.
st=$(soap_post /onvif/ptz_service '<tptz:ContinuousMove><tptz:ProfileToken>front_sd</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x="0.8" y="0.0"/></tptz:Velocity></tptz:ContinuousMove>')
[ "$st" = "503" ] || fail "PTZ with no active stream returned $st, expected 503"
grep -q 'StreamNotActive' "$base/resp" || fail "PTZ no-stream fault missing StreamNotActive"

stop_svc
check_no_secrets_or_asserts
stop_mocks

# --- scenario 2: always streaming -> /readyz 200, /metrics, ONVIF, PTZ -------
# (front uses the default press-and-hold PTZ)

start_mock 1 0 # front: PTZ capable, audio=on
start_mock 2 1 # drive: NO PTZ (MOCK_NO_PTZ=1), audio=off
write_conf always "$mock1_port" "$mock2_port"
start_svc

wait_log 'event=h264_ready camera=front stream=sd'
wait_log 'event=audio_ready camera=front stream=sd'
wait_log 'event=h264_ready camera=drive stream=hd'

st=$(http_req GET /readyz)
[ "$st" = "200" ] || fail "/readyz while streaming returned $st"

# Device service actions.
st=$(soap_post /onvif/device_service '<tds:GetDeviceInformation/>')
[ "$st" = "200" ] || fail "GetDeviceInformation returned $st"
grep -q 'V380-Restreamer' "$base/resp" || fail "manufacturer missing"

st=$(soap_post /onvif/device_service '<tds:GetCapabilities/>')
[ "$st" = "200" ] || fail "GetCapabilities returned $st"
grep -q '/onvif/media_service' "$base/resp" || fail "media XAddr missing"
grep -q '/onvif/ptz_service' "$base/resp" || fail "ptz XAddr missing when front has PTZ"

st=$(soap_post /onvif/device_service '<tds:GetServices/>')
[ "$st" = "200" ] || fail "GetServices returned $st"
st=$(soap_post /onvif/device_service '<tds:GetSystemDateAndTime/>')
[ "$st" = "200" ] || fail "GetSystemDateAndTime returned $st"

# Media service: GetProfiles, Audio configs, and GetStreamUri matching RTSP/SDP.
st=$(soap_post /onvif/media_service '<trt:GetProfiles/>')
[ "$st" = "200" ] || fail "GetProfiles returned $st"
grep -q 'token="front_sd"' "$base/resp" || fail "front_sd profile missing"
grep -q 'token="drive_hd"' "$base/resp" || fail "drive_hd profile missing"
grep -q 'token="aec_front_sd"' "$base/resp" || fail "front_sd audio encoder missing"
grep -q '<tt:Encoding>G711</tt:Encoding>' "$base/resp" || fail "G711 missing"
grep -q 'token="ptzc_front"' "$base/resp" || fail "front PTZ config missing"
if grep -q 'token="aec_drive_hd"' "$base/resp"; then
    fail "drive_hd exposed audio encoder with audio=off"
fi
if grep -q 'token="ptzc_drive"' "$base/resp"; then
    fail "drive exposed PTZ config despite MOCK_NO_PTZ=1"
fi

st=$(soap_post /onvif/media_service '<trt:GetAudioSources/>')
[ "$st" = "200" ] || fail "GetAudioSources returned $st"
st=$(soap_post /onvif/media_service '<trt:GetAudioEncoderConfigurations/>')
[ "$st" = "200" ] || fail "GetAudioEncoderConfigurations returned $st"
st=$(soap_post /onvif/media_service '<trt:GetAudioEncoderConfiguration><trt:ConfigurationToken>aec_front_sd</trt:ConfigurationToken></trt:GetAudioEncoderConfiguration>')
[ "$st" = "200" ] || fail "GetAudioEncoderConfiguration returned $st"
st=$(soap_post /onvif/media_service '<trt:GetAudioEncoderConfigurationOptions/>')
[ "$st" = "200" ] || fail "GetAudioEncoderConfigurationOptions returned $st"

# GetStreamUri for front_sd and drive_hd, and verify both RTSP URLs play with
# matching SDP audio presence.
st=$(soap_post /onvif/media_service '<trt:GetStreamUri><trt:ProfileToken>front_sd</trt:ProfileToken></trt:GetStreamUri>')
[ "$st" = "200" ] || fail "GetStreamUri front_sd returned $st"
front_uri=$(sed -n 's/.*<tt:Uri>\([^<]*\)<\/tt:Uri>.*/\1/p' "$base/resp")
[ "$front_uri" = "rtsp://127.0.0.1:$rtsp_port/cam/front/sd" ] ||
    fail "unexpected front_sd URI: $front_uri"
"$probe" "$front_uri" tcp 2 expect-audio=yes || fail "front_sd RTSP URL failed"

st=$(soap_post /onvif/media_service '<trt:GetStreamUri><trt:ProfileToken>drive_hd</trt:ProfileToken></trt:GetStreamUri>')
[ "$st" = "200" ] || fail "GetStreamUri drive_hd returned $st"
drive_uri=$(sed -n 's/.*<tt:Uri>\([^<]*\)<\/tt:Uri>.*/\1/p' "$base/resp")
[ "$drive_uri" = "rtsp://127.0.0.1:$rtsp_port/cam/drive/hd" ] ||
    fail "unexpected drive_hd URI: $drive_uri"
"$probe" "$drive_uri" tcp 2 expect-audio=no || fail "drive_hd RTSP URL failed"

# PTZ nodes/configs: only front, no Zoom.
st=$(soap_post /onvif/ptz_service '<tptz:GetNodes/>')
[ "$st" = "200" ] || fail "GetNodes returned $st"
grep -q 'token="ptzn_front"' "$base/resp" || fail "ptzn_front missing"
if grep -qE 'ptzn_drive|Zoom' "$base/resp"; then
    fail "GetNodes exposed drive PTZ or Zoom"
fi
st=$(soap_post /onvif/ptz_service '<tptz:GetConfigurations/>')
[ "$st" = "200" ] || fail "GetConfigurations returned $st"
st=$(soap_post /onvif/ptz_service '<tptz:GetConfigurationOptions/>')
[ "$st" = "200" ] || fail "GetConfigurationOptions returned $st"

# PTZ ContinuousMove right -> mock receives exact 16-byte right frame + auto-stop after 500 ms.
st=$(soap_post /onvif/ptz_service '<tptz:ContinuousMove><tptz:ProfileToken>front_sd</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x="0.8" y="0.0"/></tptz:Velocity><tptz:Timeout>PT0.3S</tptz:Timeout></tptz:ContinuousMove>')
[ "$st" = "200" ] || fail "ContinuousMove right returned $st"
wait_mock "$base/mock1.out" '^ptz right$'
wait_mock "$base/mock1.out" '^ptz stop$'

# Explicit up + Stop.
st=$(soap_post /onvif/ptz_service '<tptz:ContinuousMove><tptz:ProfileToken>front_sd</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x="0.0" y="0.9"/></tptz:Velocity><tptz:Timeout>PT2S</tptz:Timeout></tptz:ContinuousMove>')
[ "$st" = "200" ] || fail "ContinuousMove up returned $st"
wait_mock "$base/mock1.out" '^ptz up$'
st=$(soap_post /onvif/ptz_service '<tptz:GetStatus><tptz:ProfileToken>front_sd</tptz:ProfileToken></tptz:GetStatus>')
[ "$st" = "200" ] || fail "GetStatus returned $st"
grep -q '<tt:PanTilt>MOVING</tt:PanTilt>' "$base/resp" || fail "GetStatus not MOVING"
st=$(soap_post /onvif/ptz_service '<tptz:Stop><tptz:ProfileToken>front_sd</tptz:ProfileToken></tptz:Stop>')
[ "$st" = "200" ] || fail "Stop returned $st"
st=$(soap_post /onvif/ptz_service '<tptz:GetStatus><tptz:ProfileToken>front_sd</tptz:ProfileToken></tptz:GetStatus>')
[ "$st" = "200" ] || fail "GetStatus after stop returned $st"
grep -q '<tt:PanTilt>IDLE</tt:PanTilt>' "$base/resp" || fail "GetStatus not IDLE after Stop"

# PTZ on non-PTZ camera (drive) rejected with 400 SOAP fault.
st=$(soap_post /onvif/ptz_service '<tptz:ContinuousMove><tptz:ProfileToken>drive_hd</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x="0.5" y="0"/></tptz:Velocity></tptz:ContinuousMove>')
[ "$st" = "400" ] || fail "PTZ on non-PTZ camera returned $st"
st=$(soap_post /onvif/ptz_service '<tptz:GetStatus><tptz:ProfileToken>drive_hd</tptz:ProfileToken></tptz:GetStatus>')
[ "$st" = "400" ] || fail "GetStatus on non-PTZ camera returned $st"
grep -q 'ActionNotSupported' "$base/resp" ||
    fail "GetStatus on non-PTZ camera did not return ActionNotSupported"

# ONVIF actions are bound to their service endpoint.
st=$(soap_post /onvif/device_service '<tptz:GetNodes/>')
[ "$st" = "400" ] || fail "PTZ action on device endpoint returned $st"
grep -q 'ActionNotSupported' "$base/resp" ||
    fail "PTZ action on device endpoint did not return ActionNotSupported"
st=$(soap_post /onvif/ptz_service '<tds:GetDeviceInformation/>')
[ "$st" = "400" ] || fail "Device action on PTZ endpoint returned $st"

# Rate limit: 6 rapid PTZ commands within 1 s must trigger 429 on the 6th.
# Issue the six requests back-to-back from one process, one connection at a
# time to stay under the per-IP HTTP client cap, so the burst does not depend
# on per-request Python startup time.
sleep 1.1
burst=$(python3 -I - "$http_port" <<'PY'
import socket, sys
port = int(sys.argv[1])
body = ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:tptz="http://www.onvif.org/ver20/ptz/wsdl" '
        'xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>'
        '<tptz:ContinuousMove><tptz:ProfileToken>front_sd</tptz:ProfileToken>'
        '<tptz:Velocity><tt:PanTilt x="-0.5" y="0"/></tptz:Velocity>'
        '<tptz:Timeout>PT0.5S</tptz:Timeout></tptz:ContinuousMove>'
        '</s:Body></s:Envelope>').encode()
head = (f"POST /onvif/ptz_service HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
        "Content-Type: application/soap+xml; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n\r\n").encode()
statuses = []
for _ in range(6):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(head + body)
    data = b""
    while b"\r\n" not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    statuses.append(data.split(b" ")[1].decode() if b" " in data else "0")
print(",".join(statuses))
PY
)
for s in $(printf '%s' "$burst" | tr ',' ' '); do
    [ "$s" = "200" ] || [ "$s" = "429" ] ||
        fail "unexpected PTZ burst status $s in $burst"
done
case ",$burst," in
    *,429,*) ;;
    *) fail "PTZ rate limit did not trigger 429 on 6 rapid commands: $burst" ;;
esac
wait_mock "$base/mock1.out" '^ptz left$'

# Malformed XML and DTD/XXE rejected with 400 SOAP Fault.
st=$(http_req POST /onvif/device_service '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><s:Envelope><s:Body><a/></s:Body></s:Envelope>')
[ "$st" = "400" ] || fail "DTD/XXE XML returned $st"
grep -q 's:Fault' "$base/resp" || fail "DTD rejection did not return SOAP Fault"
st=$(http_req POST /onvif/device_service '<broken><xml>')
[ "$st" = "400" ] || fail "malformed XML returned $st"

# ONVIF rejects browser simple-request CSRF (wrong/missing Content-Type).
st=$(python3 -I - "$http_port" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(b"POST /onvif/ptz_service HTTP/1.1\r\nHost: 127.0.0.1\r\n"
          b"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}")
data = s.recv(4096).decode("latin1")
s.close()
print(data.split(" ")[1] if " " in data else "0")
PY
)
[ "$st" = "415" ] || fail "ONVIF text/plain POST returned $st, expected 415"

# HTTP error handling: 404, 405, and 501 for chunked Transfer-Encoding.
st=$(http_req GET /unknown)
[ "$st" = "404" ] || fail "unknown path returned $st"
st=$(http_req POST /healthz '')
[ "$st" = "405" ] || fail "POST /healthz returned $st"
st=$(python3 -I - "$http_port" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
s.sendall(b"POST /onvif/device_service HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
data = s.recv(4096).decode("latin1")
s.close()
print(data.split(" ")[1] if " " in data else "0")
PY
)
[ "$st" = "501" ] || fail "chunked request returned $st, expected 501"

# /metrics exposes Prometheus counters with camera names and zero device IDs.
st=$(http_req GET /metrics)
[ "$st" = "200" ] || fail "/metrics returned $st"
grep -q 'v380_camera_stream_up{camera="front",stream="sd"} 1' "$base/resp" ||
    fail "/metrics missing front/sd stream_up"
grep -qE 'v380_camera_ptz_commands_total\{camera="front"\} [1-9]' "$base/resp" ||
    fail "/metrics missing front ptz_commands_total"
grep -qE 'v380_camera_ptz_dropped_total\{camera="front"\} [1-9]' "$base/resp" ||
    fail "/metrics missing front ptz_dropped_total"
if grep -qE '12345|67890' "$base/resp"; then
    fail "/metrics leaked camera device ID"
fi

stop_svc
check_no_secrets_or_asserts
stop_mocks

# --- scenario 4: ptz_step = on cuts every move to one 300 ms step ------------

start_mock 1 0 # front: PTZ capable
start_mock 2 1
write_conf always "$mock1_port" "$mock2_port" on
start_svc
wait_log 'event=h264_ready camera=front stream=sd'

right_before=$(grep -c '^ptz right$' "$base/mock1.out" || true)
stop_before=$(grep -c '^ptz stop$' "$base/mock1.out" || true)
# A 2 s hold is asked for; the camera must get three direction frames (0,
# 100, 200 ms) and the neutral frame at 300 ms instead of twenty of them.
st=$(soap_post /onvif/ptz_service '<tptz:ContinuousMove><tptz:ProfileToken>front_sd</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x="0.8" y="0.0"/></tptz:Velocity><tptz:Timeout>PT2S</tptz:Timeout></tptz:ContinuousMove>')
[ "$st" = "200" ] || fail "step-mode ContinuousMove returned $st"
i=0
while [ "$(grep -c '^ptz stop$' "$base/mock1.out")" -le "$stop_before" ] &&
      [ $i -lt 100 ]; do
    i=$((i + 1))
    sleep 0.1
done
[ "$(grep -c '^ptz stop$' "$base/mock1.out")" -gt "$stop_before" ] ||
    fail "step mode did not stop by itself"
sleep 0.5 # past the asked-for hold's first repeats: no frame may follow
right_after=$(grep -c '^ptz right$' "$base/mock1.out" || true)
[ "$((right_after - right_before))" -eq 3 ] ||
    fail "step mode sent $((right_after - right_before)) direction frames, expected 3"
st=$(soap_post /onvif/ptz_service '<tptz:GetStatus><tptz:ProfileToken>front_sd</tptz:ProfileToken></tptz:GetStatus>')
[ "$st" = "200" ] || fail "GetStatus after the step returned $st"
grep -q '<tt:PanTilt>IDLE</tt:PanTilt>' "$base/resp" ||
    fail "GetStatus not IDLE after the step"

stop_svc
check_no_secrets_or_asserts
stop_mocks

# --- scenario 5: maximum-size config fits /metrics and GetProfiles ----------

rtsp_port=$("$probe" --free-port)
http_port=$("$probe" --free-port)
while [ "$http_port" = "$rtsp_port" ]; do http_port=$("$probe" --free-port); done
{
    cat <<EOF
[server]
bind = 127.0.0.1
rtsp_port = $rtsp_port
http_port = $http_port
stream_mode = on_demand
EOF
    i=0
    while [ "$i" -lt 16 ]; do
        name=$(printf 'cam%02d' "$i")
        while [ "${#name}" -lt 64 ]; do name="${name}x"; done
        cat <<EOF

[camera $name]
id = $((2000 + i))
ip = 127.0.0.1
password_file = $pw
streams = sd,hd
audio = on
EOF
        i=$((i + 1))
    done
} > "$base/v380.conf"
start_svc

st=$(http_req GET /metrics)
[ "$st" = "200" ] || fail "/metrics overflowed on max config: $st"
grep -q 'v380_camera_stream_up{camera="cam0' "$base/resp" ||
    fail "/metrics missing max-config camera"
grep -qE '^v380_rtsp_pool_free_chunks [0-9]+$' "$base/resp" ||
    fail "/metrics missing v380_rtsp_pool_free_chunks"
grep -q 'v380_http_connections_rejected_total{reason="per_ip"}' "$base/resp" ||
    fail "/metrics missing HTTP rejection counter"

st=$(soap_post /onvif/media_service '<trt:GetProfiles/>')
[ "$st" = "200" ] || fail "GetProfiles overflowed on max config: $st"
grep -q 'token="cam0' "$base/resp" ||
    fail "GetProfiles missing max-config profile"

stop_svc
check_no_secrets_or_asserts

echo "http/onvif/ptz integration tests passed"
