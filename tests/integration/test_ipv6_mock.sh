#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Integration test: IPv6 listeners and dual-stack "::" operation for
# HTTP/ONVIF, RTSP TCP and RTSP unicast UDP (PLAN.md sections 7, 11, 12, 17).
# args: <service binary> <mock camera binary> <rtsp probe binary>

set -eu

# IPv6 may be disabled on the host (common in containers); when an
# unprivileged user+network namespace is available, re-run there with a
# loopback interface that has ::1 so the IPv6 assertions always execute.
if [ "${V380_TEST_NETNS:-0}" != "1" ] &&
    command -v unshare >/dev/null 2>&1 &&
    command -v ip >/dev/null 2>&1 &&
    unshare -Urn sh -c 'ip link set lo up' >/dev/null 2>&1; then
    V380_TEST_NETNS=1
    export V380_TEST_NETNS
    exec unshare -Urn sh -c \
        'ip link set lo up >/dev/null 2>&1 || true; exec "$0" "$@"' \
        "$0" "$@"
fi

svc=$1
mock=$2
probe=$3
base=$(pwd)/ipv6-work
pwtext='s3cr3t-V6!'
export MOCK_PASSWORD="$pwtext"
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
pw=$base/cam.password
printf '%s\n' "$pwtext" > "$pw"
chmod 600 "$pw"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

"$mock" 0 1001 stream:0 tone > "$base/mock.out" 2>&1 &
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

rtsp_port=$("$probe" --free-port)
http_port=$("$probe" --free-port)
while [ "$http_port" = "$rtsp_port" ]; do
    http_port=$("$probe" --free-port)
done
cat > "$base/v380.conf" <<CONF
[server]
bind = ::
rtsp_port = $rtsp_port
http_port = $http_port
stream_mode = always

[camera front]
id = 12345
ip = 127.0.0.1
port = $mock_port
streams = sd
password_file = $pw
CONF

: > "$base/svc.log"
"$svc" --config "$base/v380.conf" >> "$base/svc.log" 2>&1 &
svc_pid=$!
i=0
while [ $i -lt 150 ]; do
    if grep -q 'event=h264_ready camera=front stream=sd' "$base/svc.log" \
            2>/dev/null; then
        break
    fi
    kill -0 "$svc_pid" 2>/dev/null || break
    i=$((i + 1))
    sleep 0.1
done
[ "$i" -lt 150 ] || fail "service did not become ready: $(tail -n 5 "$base/svc.log")"

python3 -I - "$http_port" "$rtsp_port" <<'PY'
import socket
import sys

http_port = int(sys.argv[1])
rtsp_port = int(sys.argv[2])


def http_raw(family, addr, host_header, method, path, body=b"", extra=None):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((addr, http_port))
    head = f"{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n" \
           "Connection: close\r\n"
    if extra:
        for k, v in extra.items():
            head += f"{k}: {v}\r\n"
    if body:
        head += f"Content-Length: {len(body)}\r\n"
    s.sendall(head.encode("ascii") + b"\r\n" + body)
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    s.close()
    h, _, b = data.partition(b"\r\n\r\n")
    status = int(h.split(b" ")[1])
    return status, h.decode("latin1"), b


def have_ipv6():
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.bind(("::1", 0))
        s.close()
        return True
    except OSError:
        return False


HAVE_V6 = have_ipv6()

# HTTP: IPv4 client on the dual-stack listener, then IPv6 with bracketed Host.
st, _, body = http_raw(socket.AF_INET, "127.0.0.1", "127.0.0.1", "GET",
                       "/healthz")
assert st == 200 and body == b"ok\n", (st, body)
if HAVE_V6:
    st, _, body = http_raw(socket.AF_INET6, "::1", "[::1]", "GET", "/healthz")
    assert st == 200 and body == b"ok\n", (st, body)
    st, _, body = http_raw(socket.AF_INET6, "::1", "localhost", "GET",
                           "/healthz")
    assert st == 200 and body == b"ok\n", (st, body)
    st, _, _ = http_raw(socket.AF_INET6, "::1", "evil.example", "GET",
                        "/healthz")
    assert st == 403, st

    soap = (b'<?xml version="1.0"?><s:Envelope '
            b'xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
            b'<trt:GetStreamUri xmlns:trt="http://www.onvif.org/ver10/media/wsdl">'
            b'<trt:ProfileToken>front_sd</trt:ProfileToken>'
            b'</trt:GetStreamUri></s:Body></s:Envelope>')
    st, _, body = http_raw(
        socket.AF_INET6, "::1", f"[::1]:{http_port}", "POST",
        "/onvif/media_service", soap,
        {"Content-Type": "application/soap+xml; charset=utf-8"})
    assert st == 200, (st, body)
    want = f"<tt:Uri>rtsp://[::1]:{rtsp_port}/cam/front/sd</tt:Uri>".encode()
    assert want in body, body


class Rtsp:
    def __init__(self, family, addr):
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect((addr, rtsp_port))
        self.buf = b""
        self.cseq = 0

    def _consume_frames(self):
        while self.buf.startswith(b"$"):
            if len(self.buf) < 4:
                return False
            total = 4 + int.from_bytes(self.buf[2:4], "big")
            if len(self.buf) < total:
                return False
            self.buf = self.buf[total:]
        return True

    def request(self, method, url, headers=None):
        self.cseq += 1
        lines = [f"{method} {url} RTSP/1.0", f"CSeq: {self.cseq}"]
        if headers:
            lines += [f"{k}: {v}" for k, v in headers.items()]
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))
        while True:
            ready = self._consume_frames()
            if ready and b"\r\n\r\n" in self.buf:
                break
            chunk = self.sock.recv(65536)
            assert chunk, "connection closed"
            self.buf += chunk
        head, _, rest = self.buf.partition(b"\r\n\r\n")
        cl = 0
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length":
                cl = int(v.strip())
        while len(rest) < cl:
            chunk = self.sock.recv(65536)
            assert chunk, "connection closed"
            rest += chunk
        body = rest[:cl]
        self.buf = rest[cl:]
        status = int(head.split(b" ")[1])
        hdrs = {}
        for line in head.split(b"\r\n")[1:]:
            k, _, v = line.partition(b":")
            hdrs[k.strip().lower().decode()] = v.strip().decode("latin1")
        return status, hdrs, body

    def next_interleaved(self):
        while len(self.buf) < 4 or self.buf[0:1] != b"$":
            if self.buf and self.buf[0:1] != b"$":
                break
            chunk = self.sock.recv(65536)
            assert chunk, "connection closed"
            self.buf += chunk
        assert self.buf[0:1] == b"$" and len(self.buf) >= 4, self.buf[:16]
        return self.buf[0:4]

    def close(self):
        self.sock.close()


def rtsp_tcp(family, addr, authority, sdp_line):
    r = Rtsp(family, addr)
    url = f"rtsp://{authority}/cam/front/sd"
    st, hdrs, body = r.request("DESCRIBE", url,
                               {"Accept": "application/sdp"})
    assert st == 200, st
    assert f"rtsp://{authority}/cam/front/sd/" in hdrs["content-base"], hdrs
    assert sdp_line in body, body
    st, hdrs, _ = r.request("SETUP", url,
                            {"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"})
    assert st == 200, (st, hdrs)
    session = hdrs["session"]
    st, _, _ = r.request("PLAY", url, {"Session": session,
                                       "Range": "npt=now-"})
    assert st == 200, st
    prefix = r.next_interleaved()
    assert prefix[0:1] == b"$" and prefix[1] == 0, prefix
    r.request("TEARDOWN", url, {"Session": session})
    r.close()


def udp_pair(family, addr):
    for _ in range(200):
        r = socket.socket(family, socket.SOCK_DGRAM)
        r.bind((addr, 0))
        p = r.getsockname()[1]
        if p & 1:
            r.close()
            continue
        c = socket.socket(family, socket.SOCK_DGRAM)
        try:
            c.bind((addr, p + 1))
        except OSError:
            r.close()
            c.close()
            continue
        return r, c, p, p + 1
    raise AssertionError("no even UDP port pair")


def rtsp_udp(family, addr, authority):
    rtp, rtcp, p1, p2 = udp_pair(family, addr)
    r = Rtsp(family, addr)
    url = f"rtsp://{authority}/cam/front/sd"
    st, hdrs, _ = r.request(
        "SETUP", url,
        {"Transport": f"RTP/AVP;unicast;client_port={p1}-{p2}"})
    assert st == 200, (st, hdrs)
    assert "server_port=" in hdrs["transport"], hdrs
    session = hdrs["session"]
    st, _, _ = r.request("PLAY", url, {"Session": session,
                                       "Range": "npt=now-"})
    assert st == 200, st
    rtp.settimeout(5)
    pkt, _ = rtp.recvfrom(65536)
    assert len(pkt) >= 12 and (pkt[0] >> 6) == 2, pkt[:16]
    r.request("TEARDOWN", url, {"Session": session})
    r.close()
    rtp.close()
    rtcp.close()


if HAVE_V6:
    rtsp_tcp(socket.AF_INET6, "::1", f"[::1]:{rtsp_port}",
             b"c=IN IP6 ::1\r\n")
rtsp_tcp(socket.AF_INET, "127.0.0.1", f"127.0.0.1:{rtsp_port}",
         b"c=IN IP4 127.0.0.1\r\n")
if HAVE_V6:
    rtsp_udp(socket.AF_INET6, "::1", f"[::1]:{rtsp_port}")
rtsp_udp(socket.AF_INET, "127.0.0.1", f"127.0.0.1:{rtsp_port}")
if not HAVE_V6:
    print("note: IPv6 loopback unavailable; skipped ::1 client checks")
PY

if grep -q 'event=assert_failed' "$base/svc.log"; then
    fail "service raised an assertion failure"
fi
if grep -qF -- "$pwtext" "$base/svc.log"; then
    fail "password text leaked into the log"
fi
echo "ipv6 tests passed"
