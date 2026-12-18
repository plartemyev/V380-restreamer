#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: optional Digest authentication shared by HTTP/ONVIF and
# RTSP, DNS-rebinding Host guard, and the live555 Content-Base Digest URI on
# SETUP (PLAN.md sections 11.5, 12.1, 12.2, 17).
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

svc=$1
mock=$2
probe=$3
base=$(pwd)/auth-services-work
pwtext='s3cr3t-CAM!'
authuser='operator'
authpass='s3cr3t-AUTH!'
export MOCK_PASSWORD="$pwtext"
svc_pid=0
mock_pid=0
rtsp_port=0
http_port=0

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
pw=$base/cam.password
authpw=$base/auth.password
printf '%s\n' "$pwtext" > "$pw"
printf '%s\n' "$authpass" > "$authpw"
chmod 600 "$pw" "$authpw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

"$mock" 0 1001 stream:0 tone > "$base/mock.out" 2>&1 &
mock_pid=$!
i=0
while [ $i -lt 150 ]; do
    if grep -q '^ready ' "$base/mock.out" 2>/dev/null; then
        mock_port=$(sed -n 's/^ready \([0-9][0-9]*\)$/\1/p' "$base/mock.out")
        [ -n "$mock_port" ] || fail "mock port not reported"
        break
    fi
    i=$((i + 1))
    sleep 0.1
done
[ "$i" -lt 150 ] || fail "mock did not become ready"

rtsp_port=$("$probe" --free-port)
http_port=$("$probe" --free-port)
while [ "$http_port" = "$rtsp_port" ]; do
    http_port=$("$probe" --free-port)
done
cat > "$base/v380.conf" <<EOF
[server]
bind = 127.0.0.1
http_bind = 127.0.0.1
rtsp_port = $rtsp_port
http_port = $http_port
stream_mode = always
auth_user = $authuser
auth_password_file = $authpw

[camera front]
id = 12345
ip = 127.0.0.1
port = $mock_port
streams = sd
audio = on
password_file = $pw
EOF

: > "$base/svc.log"
"$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
svc_pid=$!
i=0
while [ $i -lt 150 ]; do
    if grep -q 'component=http event=listening' "$base/svc.log" 2>/dev/null &&
        grep -q 'event=h264_ready camera=front stream=sd' "$base/svc.log" \
            2>/dev/null; then
        break
    fi
    kill -0 "$svc_pid" 2>/dev/null || break
    i=$((i + 1))
    sleep 0.1
done
[ "$i" -lt 150 ] || fail "service did not become ready: $(tail -n 5 "$base/svc.log")"

python3 -I - "$http_port" "$rtsp_port" "$authuser" "$authpass" <<'PY'
import hashlib
import http.client
import re
import socket
import sys

http_port = int(sys.argv[1])
rtsp_port = int(sys.argv[2])
user = sys.argv[3]
password = sys.argv[4]
realm = "v380-restreamer"


def md5(s):
    return hashlib.md5(s.encode("ascii")).hexdigest()


def http_req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
    h = {"Host": "127.0.0.1"}
    if headers:
        h.update(headers)
    conn.request(method, path, body=body, headers=h)
    resp = conn.getresponse()
    data = resp.read()
    hdrs = dict(resp.getheaders())
    conn.close()
    return resp.status, hdrs, data


status, hdrs, _ = http_req("GET", "/healthz")
assert status == 401, f"unauthenticated healthz returned {status}"
chal = hdrs.get("WWW-Authenticate", "")
m = re.search(r'nonce="([0-9a-f]+)"', chal)
assert m, f"no digest nonce in {chal!r}"
nonce = m.group(1)
assert 'qop="auth"' in chal and "algorithm=MD5" in chal, chal

ha1 = md5(f"{user}:{realm}:{password}")
ha2 = md5("GET:/healthz")
resp = md5(f"{ha1}:{nonce}:00000001:cnonce1:auth:{ha2}")
auth = (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
        f'uri="/healthz", qop=auth, nc=00000001, cnonce="cnonce1", '
        f'response="{resp}", algorithm=MD5')
status, _, data = http_req("GET", "/healthz", headers={"Authorization": auth})
assert status == 200 and data == b"ok\n", f"authenticated healthz: {status}"

wrong_ha1 = md5(f"{user}:{realm}:wrong")
wrong = md5(f"{wrong_ha1}:{nonce}:00000001:cnonce1:auth:{ha2}")
bad_auth = auth.replace(resp, wrong)
status, _, _ = http_req("GET", "/healthz", headers={"Authorization": bad_auth})
assert status == 401, f"wrong digest returned {status}"

status, _, _ = http_req("GET", "/healthz", headers={"Host": "evil.example"})
assert status == 403, f"foreign Host returned {status}"
status, _, _ = http_req("GET", "/healthz",
                        headers={"Host": "localhost", "Authorization": auth})
assert status == 200, f"localhost Host returned {status}"

soap = (b'<?xml version="1.0"?><s:Envelope '
        b'xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
        b'<tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>'
        b'</s:Body></s:Envelope>')
soap_hdrs = {"Content-Type": "application/soap+xml; charset=utf-8"}
status, _, _ = http_req("POST", "/onvif/device_service", soap.decode(),
                        soap_hdrs)
assert status == 401, f"unauthenticated ONVIF returned {status}"
ha2_post = md5("POST:/onvif/device_service")
resp_post = md5(f"{ha1}:{nonce}:00000001:cnonce1:auth:{ha2_post}")
auth_post = (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
             f'uri="/onvif/device_service", qop=auth, nc=00000001, '
             f'cnonce="cnonce1", response="{resp_post}", algorithm=MD5')
post_hdrs = dict(soap_hdrs)
post_hdrs["Authorization"] = auth_post
status, _, body = http_req("POST", "/onvif/device_service", soap.decode(),
                           post_hdrs)
assert status == 200 and b"GetDeviceInformationResponse" in body, \
    f"authenticated ONVIF returned {status}: {body!r}"


def rtsp_read(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    m = re.search(rb"(?im)^Content-Length: ([0-9]+)\r\n", head + b"\r\n")
    need = int(m.group(1)) if m else 0
    while len(rest) < need:
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
    return head.decode("latin1"), rest[:need]


def rtsp_send(sock, text):
    sock.sendall(text.encode("latin1"))
    return rtsp_read(sock)


def rtsp_digest(method, uri, nonce):
    h1 = md5(f"{user}:{realm}:{password}")
    h2 = md5(f"{method}:{uri}")
    response = md5(f"{h1}:{nonce}:{h2}")
    return (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
            f'uri="{uri}", response="{response}"')


s = socket.create_connection(("127.0.0.1", rtsp_port), timeout=5)
url = f"rtsp://127.0.0.1:{rtsp_port}/cam/front/sd"
head, _ = rtsp_send(s, f"OPTIONS {url} RTSP/1.0\r\nCSeq: 1\r\n\r\n")
assert head.startswith("RTSP/1.0 401 "), head
m = re.search(r'nonce="([0-9a-f]+)"', head)
assert m, head
rtsp_nonce = m.group(1)
head, _ = rtsp_send(
    s, f"OPTIONS {url} RTSP/1.0\r\nCSeq: 2\r\nAuthorization: "
       f"{rtsp_digest('OPTIONS', url, rtsp_nonce)}\r\n\r\n")
assert head.startswith("RTSP/1.0 200 "), head

head, _ = rtsp_send(s, f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 3\r\n\r\n")
assert head.startswith("RTSP/1.0 401 "), head
auth_desc = rtsp_digest("DESCRIBE", url, rtsp_nonce)
head, body = rtsp_send(
    s, f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 4\r\n"
       f"Authorization: {auth_desc}\r\n\r\n")
assert head.startswith("RTSP/1.0 200 "), head
assert b"m=video" in body, body
m = re.search(r"(?im)^Content-Base: (\S+)\r\n", head)
assert m, head
base_url = m.group(1)
assert base_url.endswith("/"), base_url

# live555/VLC signs SETUP with the DESCRIBE Content-Base, not the track URL.
setup_url = base_url + "trackID=0"
auth_setup = rtsp_digest("SETUP", base_url, rtsp_nonce)
head, _ = rtsp_send(
    s, f"SETUP {setup_url} RTSP/1.0\r\nCSeq: 5\r\n"
       f"Authorization: {auth_setup}\r\n"
       f"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n")
assert head.startswith("RTSP/1.0 200 "), head
s.close()
print("auth services checks passed")
PY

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
[ "$rc" -eq 0 ] || fail "service exited with rc=$rc"
kill "$mock_pid" >/dev/null 2>&1 || true
wait "$mock_pid" 2>/dev/null || true
mock_pid=0

if grep -q 'event=assert_failed' "$base/svc.log"; then
    fail "assertion failure logged: $(grep 'event=assert_failed' "$base/svc.log" | head -n 1)"
fi
if grep -qF -- "$authpass" "$base/svc.log" ||
    grep -qF -- "$pwtext" "$base/svc.log"; then
    fail "secret material leaked into service log"
fi
echo "auth services integration tests passed"
